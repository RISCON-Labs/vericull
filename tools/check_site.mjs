// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// Pre-deploy verification gate for Vericull v5.0.0 Open-Source Release (vericull.risconlabs.com).
// Verifies the bilingual pages, scripts, Worker, Python package, C++17 core, and release SDK:
//   1. Exact SHA-256 & Ed25519 parity across forensic-dossiers.json, manifest.json, native C++17 source, GBDT v4, and 480-record corpus
//   2. Standard open-source packaging (LICENSE-MIT, verbatim LICENSE-APACHE, THIRD_PARTY_NOTICES.txt, pyproject.toml, CI workflow)
//   3. Configured upstream and private-corpus fingerprint scans, plus commercial-pricing and dependency checks
//   4. Refero warm-paper design-system invariants, strict CSP, font preloads, and 100% EN/KO DOM ID parity across all 6 page pairs
//   5. Node unit/CLI/Worker/Suite tests + isolated stdlib Python (`python3 -I`) verifiers and 5-service Suite presets.

import { readFileSync, existsSync, readdirSync, statSync, mkdtempSync, rmSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { execFileSync } from "node:child_process";
import { liveTestPaths } from "./run_public_tests.mjs";
import { tmpdir } from "node:os";
import { inflateSync, gunzipSync } from "node:zlib";
import { join, dirname, extname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  BUNDLE_MANIFEST_V4_1,
  RELEASE_MODEL_TREES_SHA256,
  RELEASE_PATTERN_CATALOG_SHA256,
  buildBundleMessage,
  buildCanonicalRecordString,
  canonicalJsonValue,
  modelTreesSha256,
  patternCatalogSha256,
  verifySuiteReceiptWeb,
} from "../public/scripts/verifier-core.js";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const PUB = join(SITE, "public");
const problems = [];
const ok = [];
const check = (cond, what) => (cond ? ok.push(what) : problems.push(what));
const read = (p) => readFileSync(join(PUB, p), "utf8");
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

const block = (html, id) => {
  const m = html.match(new RegExp(`<script type="application/json" id="${id}">([\\s\\S]*?)</script>`));
  return m ? JSON.parse(m[1]) : null;
};

// <review-pure name="parseNodeTestTap">
// P3-N11: the counts the node:test runner itself reports (TAP reporter), not a source estimate.
function parseNodeTestTap(text) {
  const out = { tests: null, pass: null, fail: null, cancelled: null, skipped: null, todo: null, skippedNames: [], todoNames: [] };
  for (const line of String(text).split(/\r?\n/)) {
    const total = /^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$/.exec(line);
    if (total) {
      out[total[1]] = Number(total[2]);
      continue;
    }
    const point = /^\s*ok \d+ - (.*?) # (SKIP|TODO)\b/i.exec(line);
    if (point) (point[2].toUpperCase() === "SKIP" ? out.skippedNames : out.todoNames).push(point[1]);
  }
  return out;
}
// </review-pure>

// <review-pure name="testRunProblems">
// Every test of the release suite is critical: any failed, cancelled, skipped or todo test fails the
// gate, except a skip listed for the current platform (the POSIX-only special-file tests on win32).
function testRunProblems(summary, platform, platformSkips = {}) {
  const problems = [];
  const keys = ["tests", "pass", "fail", "cancelled", "skipped", "todo"];
  if (keys.some((key) => !Number.isInteger(summary[key]))) return ["the test runner printed no complete TAP summary"];
  if (summary.tests === 0 || summary.pass === 0) problems.push("the test runner reported no passing tests");
  if (summary.tests !== summary.pass + summary.fail + summary.cancelled + summary.skipped + summary.todo) {
    problems.push(`runner counts do not add up: tests ${summary.tests}`);
  }
  if (summary.fail) problems.push(`${summary.fail} test(s) failed`);
  if (summary.cancelled) problems.push(`${summary.cancelled} test(s) cancelled`);
  const allowed = new Set(platformSkips[platform] || []);
  const unexpected = summary.skippedNames.filter((name) => !allowed.has(name));
  if (summary.skipped !== summary.skippedNames.length) problems.push(`${summary.skipped} skipped test(s), ${summary.skippedNames.length} named`);
  if (unexpected.length) problems.push(`critical test(s) skipped: ${unexpected.join("; ")}`);
  if (summary.todo) problems.push(`${summary.todo} todo test(s): ${summary.todoNames.join("; ")}`);
  return problems;
}
// </review-pure>

// <review-pure name="disclosureStringProblems">
// V3-2: the bilingual seal-scope disclosure must exist in each generated page's vc-strings block.
function disclosureStringProblems(strings) {
  if (!strings || typeof strings !== "object") return ["vc-strings block missing"];
  return ["editorialScope", "claimNoteLabel", "sealScope"]
    .filter((key) => typeof strings[key] !== "string" || strings[key].trim() === "" || /\bundefined\b/.test(strings[key]))
    .map((key) => `vc-strings.${key} is missing or empty`);
}
// </review-pure>

// <review-pure name="suiteEnvelopeDigest">
// V3-12: SHA-256 of "VERICULL-SUITE-V4\n" + JCS({schema, service, result}), computed here and not
// taken from the receipt.
function suiteEnvelopeMessage(receipt, canonical) {
  if (receipt.schema === "vericull.suite-receipt.v4.1") {
    // N6: a v4.1 receipt also signs the digest of the request it answers.
    return `VERICULL-SUITE-V4.1\n${canonical({
      input_sha256: receipt.input_sha256,
      result: receipt.result,
      schema: receipt.schema,
      service: receipt.service,
    })}`;
  }
  return `VERICULL-SUITE-V4\n${canonical({ schema: receipt.schema, service: receipt.service, result: receipt.result })}`;
}
function suiteEnvelopeDigest(receipt, canonical, sha256Hex) {
  return sha256Hex(Buffer.from(suiteEnvelopeMessage(receipt, canonical), "utf8"));
}
// </review-pure>

// <review-pure name="expectedPresetReceiptDigest">
// R5-8: the digest a publisher-signed preset receipt must carry, rebuilt from the preset's own
// declared schema, the service, the CLI result and (for v4.1) the digest of the preset payload
// hashed here. Returns "" for a schema this gate does not know.
function expectedPresetReceiptDigest(schema, svc, payload, result, canonical, sha256Hex) {
  if (schema === "vericull.suite-receipt.v4") {
    return sha256Hex(Buffer.from(`VERICULL-SUITE-V4\n${canonical({ schema, service: svc, result })}`, "utf8"));
  }
  if (schema === "vericull.suite-receipt.v4.1") {
    const inputDigest = sha256Hex(
      Buffer.from(`VERICULL-SUITE-INPUT-V4.1\n${canonical({ payload, service: svc })}`, "utf8")
    );
    return sha256Hex(
      Buffer.from(`VERICULL-SUITE-V4.1\n${canonical({ input_sha256: inputDigest, result, schema, service: svc })}`, "utf8")
    );
  }
  return "";
}
// </review-pure>

// <review-pure name="suitePresetEnvelopeProblem">
// R3-11 / N6: why a CLI receipt is not the envelope expected for one preset iteration, or "".
// The expected service, schema, result and request digest all come from the reference bundle and
// from hashing the preset payload here, never from the receipt under test.
function suitePresetEnvelopeProblem(receipt, svc, preset, doc, canonical, sha256Hex) {
  const entry = svc === "rtl-prove" ? (doc.rtl_presets || []).find((r) => r.preset_id === preset) : doc.suite_presets?.[svc];
  if (!entry || !entry.payload || !entry.expected_receipt) return "the reference bundle has no such preset";
  if (!receipt || receipt.schema !== "vericull.suite-receipt.v4.1") return `schema is ${receipt?.schema}, expected vericull.suite-receipt.v4.1`;
  if (receipt.service !== svc) return `service is ${receipt.service}, expected ${svc}`;
  if (canonical(receipt.result) !== canonical(entry.expected_receipt.result)) return "result differs from the expected preset result";
  const inputDigest = sha256Hex(
    Buffer.from(`VERICULL-SUITE-INPUT-V4.1\n${canonical({ payload: entry.payload, service: svc })}`, "utf8")
  );
  if (receipt.input_sha256 !== inputDigest) return "input_sha256 is not the digest of the preset payload";
  return "";
}
// </review-pure>

// <review-pure name="emittedSuiteSignatureProblems">
// V3-12: verify the signature a CLI run EMITTED with a temporary test key. The public key is derived
// here from the key file's seed (RFC 8032 via PKCS#8), never read from the receipt or the key file.
function emittedSuiteSignatureProblems(receipt, seedHex, canonical, sha256Hex, nodeCrypto) {
  const problems = [];
  if (!/^[0-9a-f]{64}$/.test(String(seedHex))) return ["test key seed is not 32 bytes of hex"];
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seedHex, "hex")]);
  const privateKey = nodeCrypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = nodeCrypto.createPublicKey(privateKey);
  const derivedHex = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const message = Buffer.from(suiteEnvelopeMessage(receipt, canonical), "utf8");
  if (receipt.receipt_sha256 !== sha256Hex(message)) problems.push("receipt_sha256 differs from the independently hashed envelope");
  if (receipt.signer_pubkey_hex !== derivedHex) problems.push("signer_pubkey_hex differs from the key derived from the test seed");
  const sig = String(receipt.ed25519_signature_hex || "");
  if (!/^[0-9a-f]{128}$/.test(sig)) {
    problems.push("no 64-byte ed25519_signature_hex emitted");
  } else if (!nodeCrypto.verify(null, message, publicKey, Buffer.from(sig, "hex"))) {
    problems.push("emitted Ed25519 signature does not verify under the derived public key");
  }
  return problems;
}
// </review-pure>

// <review-pure name="scanHtmlTags">
// L5: an HTML tokenizer for the inline-script gate. It walks the text one character at a time through
// the WHATWG tokenizer states that decide where a tag starts, what its attributes are called and where
// a raw-text element ends: data, tag name, attribute name, attribute value (double-quoted, single-quoted,
// unquoted), self-closing, comment, bogus comment, the RCDATA and RAWTEXT elements, and script data with
// its escaped and double-escaped states. Attribute names are whole names, so data-type is not type.
// No regular expression takes part. Where a browser could read the text two ways, the scan takes the
// reading that finds more tags: noscript content is tokenized, and inside svg or math only script keeps
// its raw text.
function scanHtmlTags(html) {
  const n = html.length;
  const isSpace = (ch) => ch === " " || ch === "\t" || ch === "\n" || ch === "\f" || ch === "\r";
  const isAlpha = (ch) => ch !== undefined && ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z"));
  const lower = (text) => {
    let out = "";
    for (const ch of text) out += ch >= "A" && ch <= "Z" ? String.fromCharCode(ch.charCodeAt(0) + 32) : ch;
    return out;
  };
  const tags = [];
  const problems = [];

  // Reads a tag from the first character of its name. Returns the name, the attributes in source order
  // (first occurrence of a name wins, as in a browser), the names that were repeated, and the index after ">".
  const readTag = (from) => {
    let i = from;
    while (i < n && !isSpace(html[i]) && html[i] !== "/" && html[i] !== ">") i += 1;
    const tag = { name: lower(html.slice(from, i)), attrs: [], repeated: [], selfClosing: false, terminated: false, end: n };
    const add = (name, value) => {
      if (tag.attrs.some(([known]) => known === name)) tag.repeated.push(name);
      else tag.attrs.push([name, value]);
    };
    for (;;) {
      while (i < n && isSpace(html[i])) i += 1;
      if (i >= n) return tag;
      if (html[i] === ">") {
        tag.terminated = true;
        tag.end = i + 1;
        return tag;
      }
      if (html[i] === "/") {
        if (html[i + 1] === ">") {
          tag.selfClosing = true;
          tag.terminated = true;
          tag.end = i + 2;
          return tag;
        }
        i += 1;
        continue;
      }
      // Attribute name. A "=" in first position belongs to the name.
      const nameStart = i;
      i += 1;
      while (i < n && !isSpace(html[i]) && html[i] !== "/" && html[i] !== ">" && html[i] !== "=") i += 1;
      const name = lower(html.slice(nameStart, i));
      while (i < n && isSpace(html[i])) i += 1;
      if (html[i] !== "=") {
        add(name, "");
        continue;
      }
      i += 1;
      while (i < n && isSpace(html[i])) i += 1;
      if (i >= n) {
        add(name, "");
        return tag;
      }
      if (html[i] === '"' || html[i] === "'") {
        const close = html.indexOf(html[i], i + 1);
        if (close === -1) {
          add(name, html.slice(i + 1));
          return tag;
        }
        add(name, html.slice(i + 1, close));
        i = close + 1;
        continue;
      }
      if (html[i] === ">") {
        add(name, "");
        continue;
      }
      const valueStart = i;
      while (i < n && !isSpace(html[i]) && html[i] !== ">") i += 1;
      add(name, html.slice(valueStart, i));
    }
  };

  // True when "<" + slash + name, or "<" + name, stands at `at` and is followed by white space, "/" or ">".
  const tagAt = (at, name, closing) => {
    const start = at + (closing ? 2 : 1);
    if (html[at] !== "<" || (closing && html[at + 1] !== "/")) return false;
    if (lower(html.slice(start, start + name.length)) !== name) return false;
    const after = html[start + name.length];
    return isSpace(after) || after === "/" || after === ">";
  };
  // Index of the end tag that closes an RCDATA or RAWTEXT element, or -1.
  const rawTextEnd = (from, name) => {
    for (let i = html.indexOf("<", from); i !== -1; i = html.indexOf("<", i + 1)) if (tagAt(i, name, true)) return i;
    return -1;
  };
  // Index of the end tag that closes a script element, or -1. mode 0 is script data, 1 is escaped
  // (after "<!--"), 2 is double-escaped (after "<script" inside the escaped part).
  const scriptEnd = (from) => {
    let mode = 0;
    let i = from;
    while (i < n) {
      if (mode !== 0 && html.startsWith("-->", i)) {
        mode = 0;
        i += 3;
      } else if (html[i] !== "<") {
        i += 1;
      } else if (mode === 0 && html.startsWith("<!--", i)) {
        mode = 1;
        i += 2;
      } else if (mode !== 2 && tagAt(i, "script", true)) {
        return i;
      } else if (mode === 1 && tagAt(i, "script", false)) {
        mode = 2;
        i += 7;
      } else if (mode === 2 && tagAt(i, "script", true)) {
        mode = 1;
        i += 8;
      } else {
        i += 1;
      }
    }
    return -1;
  };

  const RAW_TEXT = ["style", "xmp", "iframe", "noembed", "noframes", "textarea", "title"];
  let foreign = 0;
  // Open HTML <template> elements. What stands inside one is inert, so a tag read there carries inTemplate.
  // An end tag </template> closes the innermost one together with any svg or math opened inside it.
  let templates = 0;
  let i = 0;
  while (i < n) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;
    const next = html[lt + 1];
    if (next === "!" && html.startsWith("<!--", lt)) {
      const body = lt + 4;
      if (html[body] === ">") {
        i = body + 1;
      } else if (html.startsWith("->", body)) {
        i = body + 2;
      } else {
        const ends = [[html.indexOf("-->", body), 3], [html.indexOf("--!>", body), 4]].filter(([at]) => at !== -1).sort((a, b) => a[0] - b[0]);
        if (!ends.length) problems.push("a comment is not closed");
        i = ends.length ? ends[0][0] + ends[0][1] : n;
      }
    } else if (next === "!" || next === "?" || (next === "/" && !isAlpha(html[lt + 2]) && html[lt + 2] !== ">")) {
      // Doctype or bogus comment: it ends at the first ">".
      const gt = html.indexOf(">", lt + 2);
      i = gt === -1 ? n : gt + 1;
    } else if (next === "/" && html[lt + 2] === ">") {
      i = lt + 3;
    } else if (next === "/") {
      const tag = readTag(lt + 2);
      if (!tag.terminated) problems.push(`the end tag </${tag.name} is not closed`);
      if (tag.name === "template" && templates > 0) {
        templates -= 1;
        foreign = 0;
      } else if ((tag.name === "svg" || tag.name === "math") && foreign > 0) foreign -= 1;
      i = tag.end;
    } else if (isAlpha(next)) {
      const tag = readTag(lt + 1);
      tag.start = lt;
      if (templates > 0) tag.inTemplate = true;
      tags.push(tag);
      i = tag.end;
      if (!tag.terminated) {
        problems.push(`the start tag <${tag.name} is not closed`);
      } else if (tag.name === "script") {
        const close = scriptEnd(tag.end);
        tag.body = html.slice(tag.end, close === -1 ? n : close);
        if (close === -1) problems.push("a script element is not closed");
        i = close === -1 ? n : close;
      } else if (foreign === 0 && tag.name === "plaintext") {
        i = n;
      } else if (foreign === 0 && RAW_TEXT.includes(tag.name)) {
        const close = rawTextEnd(tag.end, tag.name);
        i = close === -1 ? n : close;
      } else if (foreign === 0 && tag.name === "template") {
        templates += 1;
      } else if ((tag.name === "svg" || tag.name === "math") && !tag.selfClosing) {
        foreign += 1;
      }
    } else {
      i = lt + 1;
    }
  }
  return { tags, problems };
}
// </review-pure>

// <review-pure name="scriptGateProblems">
// L5: the inline-script gate, on the tags scanHtmlTags reports. A script element passes in two cases only.
// A data block has a type attribute that is exactly application/json or application/ld+json and no src
// attribute. A loaded script has a src attribute that starts with "/" and resolves, against the page
// address or the page's <base href> (one outside any <template>), to the site origin, has only white space as its content, and is not
// typed as a data block. Everything else counts as an executable inline script, including an element whose
// only "type" is data-type. `handlers` lists attributes whose name starts with "on", and `scriptCount`
// is the number of script elements seen.
function scriptGateProblems(html, pageUrl, origin) {
  const DATA_TYPES = ["application/json", "application/ld+json"];
  const NAMED = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
  const isHex = (ch) => (ch >= "0" && ch <= "9") || (ch >= "a" && ch <= "f") || (ch >= "A" && ch <= "F");
  const isDigit = (ch) => ch >= "0" && ch <= "9";
  const isAlnum = (ch) => ch !== undefined && (isDigit(ch) || (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z"));
  // Character references in an attribute value. "&" starts one in two cases only: "&#" followed by digits,
  // which a browser reads with or without the closing ";", and "&" followed by letters or digits and ";".
  // Any other "&" is literal text, as in /a.js?x=1&y=2. Returns null when a reference cannot be resolved here.
  const decode = (value) => {
    let out = "";
    let i = 0;
    while (i < value.length) {
      if (value[i] !== "&") {
        out += value[i];
        i += 1;
        continue;
      }
      let j = i + 1;
      if (value[j] === "#") {
        j += 1;
        const hex = value[j] === "x" || value[j] === "X";
        if (hex) j += 1;
        const first = j;
        while (j < value.length && (hex ? isHex(value[j]) : isDigit(value[j]))) j += 1;
        const digits = value.slice(first, j);
        if (!digits.length) {
          out += "&";
          i += 1;
          continue;
        }
        if (digits.length > 6) return null;
        const code = parseInt(digits, hex ? 16 : 10);
        if (code === 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return null;
        out += String.fromCodePoint(code);
        i = value[j] === ";" ? j + 1 : j;
        continue;
      }
      while (j < value.length && isAlnum(value[j])) j += 1;
      if (j === i + 1 || value[j] !== ";") {
        out += "&";
        i += 1;
        continue;
      }
      const ref = value.slice(i + 1, j);
      if (!Object.prototype.hasOwnProperty.call(NAMED, ref)) return null;
      out += NAMED[ref];
      i = j + 1;
    }
    return out;
  };
  const attr = (tag, name) => {
    const found = tag.attrs.find(([known]) => known === name);
    return found ? found[1] : undefined;
  };
  const blank = (text) => [...text].every((ch) => ch === " " || ch === "\t" || ch === "\n" || ch === "\f" || ch === "\r");
  const scan = scanHtmlTags(html);
  const scripts = scan.problems.slice();
  const handlers = [];
  let scriptCount = 0;
  let base = pageUrl;
  // A <base> inside a <template> is inert and does not set the document base address.
  const baseTag = scan.tags.find((tag) => tag.name === "base" && !tag.inTemplate && attr(tag, "href") !== undefined);
  if (baseTag) {
    const href = decode(attr(baseTag, "href"));
    if (href === null) {
      scripts.push("<base href> carries a character reference this gate does not resolve");
    } else {
      try {
        base = new URL(href, pageUrl).href;
      } catch {
        scripts.push("<base href> does not resolve");
      }
    }
  }
  for (const tag of scan.tags) {
    for (const [name] of tag.attrs) if (name.length > 2 && name.startsWith("on")) handlers.push(`<${tag.name} ${name}>`);
    if (tag.name !== "script") continue;
    scriptCount += 1;
    const shown = `<script${tag.attrs.map(([name, value]) => ` ${name}="${value}"`).join("")}>`;
    const rawType = attr(tag, "type");
    const rawSrc = attr(tag, "src");
    const type = rawType === undefined ? undefined : decode(rawType);
    const src = rawSrc === undefined ? undefined : decode(rawSrc);
    const body = tag.body === undefined ? "" : tag.body;
    let reason = "";
    if (tag.repeated.includes("type") || tag.repeated.includes("src")) reason = "type or src is given twice";
    else if (type === null || src === null) reason = "type or src carries a character reference this gate does not resolve";
    else if (src === undefined) {
      if (!DATA_TYPES.includes(type)) reason = type === undefined ? "inline script without a type attribute" : `inline script of type "${type}"`;
    } else if (DATA_TYPES.includes(type)) reason = "a data block may not have src";
    else if (!blank(body)) reason = "a script with src may not have content";
    else if (!src.startsWith("/")) reason = "src is not a path from the site root";
    else {
      let resolved = null;
      try {
        resolved = new URL(src, base);
      } catch {
        resolved = null;
      }
      if (!resolved || resolved.origin !== origin) reason = `src resolves to ${resolved ? resolved.origin : "no address"}, not to ${origin}`;
    }
    if (reason) scripts.push(`${shown}: ${reason}`);
  }
  return { scripts, handlers, scriptCount };
}
// </review-pure>

const pagePairs = [
  { slug: "home", en: "index.html", ko: "ko/index.html" },
  { slug: "about", en: "about/index.html", ko: "ko/about/index.html" },
  { slug: "suite", en: "suite/index.html", ko: "ko/suite/index.html" },
  { slug: "docs", en: "docs/index.html", ko: "ko/docs/index.html" },
  { slug: "integrations", en: "integrations/index.html", ko: "ko/integrations/index.html" },
  { slug: "downloads", en: "downloads/index.html", ko: "ko/downloads/index.html" },
  { slug: "pilot", en: "pilot/index.html", ko: "ko/pilot/index.html" },
  { slug: "security", en: "security/index.html", ko: "ko/security/index.html" },
  { slug: "security-disclosure", en: "security/disclosure/index.html", ko: "ko/security/disclosure/index.html" },
  { slug: "security-ledger", en: "security/ledger/index.html", ko: "ko/security/ledger/index.html" },
];
// Vericull Domain exists only while its engine bundle is installed (tools/install_domain_engine.py).
const domainEngine = existsSync(join(PUB, "domainre/engine/manifest.json"));
pagePairs.push({ slug: "cases", en: "cases/index.html", ko: "ko/cases/index.html" });
pagePairs.push({ slug: "pqc", en: "pqc/index.html", ko: "ko/pqc/index.html" });
const domainDocs = ["how", "record", "limits"];
if (domainEngine) {
  pagePairs.push({ slug: "domainre", en: "domainre/index.html", ko: "ko/domainre/index.html" });
  for (const doc of domainDocs) pagePairs.push({ slug: `domainre-${doc}`, en: `domainre/${doc}/index.html`, ko: `ko/domainre/${doc}/index.html` });
}

const pages = { en: read("index.html"), ko: read("ko/index.html") };
const suitePages = { en: read("suite/index.html"), ko: read("ko/suite/index.html") };
const dlPages = { en: read("downloads/index.html"), ko: read("ko/downloads/index.html") };
const pilotPages = { en: read("pilot/index.html"), ko: read("ko/pilot/index.html") };
const css = read("styles/site.css");
const headers = read("_headers");
const doc = JSON.parse(read("data/forensic-dossiers.json"));
const manifest = JSON.parse(read("releases/manifest.json"));
const packageBundlePath = join(SITE, "vericull", "data", "forensic-dossiers.json");

const verifierSha = sha256(readFileSync(join(PUB, "verify/vericull_verify.py")));
const nativeHeader = readFileSync(join(SITE, "include/vericull_core.h"));
const nativeSourceSha = sha256(
  Buffer.concat([
    nativeHeader,
    Buffer.from("\n"),
    readFileSync(join(SITE, "native/vericull_core.cpp")),
  ])
);
const gbdtModelSha = sha256(readFileSync(join(SITE, "native/vericull-gbdt-v4.json")));
const corpusSha = sha256(readFileSync(join(SITE, "corpus/vericull_benchmark_v4.jsonl")));

// 1. Trust hashes, Ed25519 keys, GBDT v4 model, 480-record corpus & JSON blocks match real files on disk.
check(
  existsSync(packageBundlePath) && sha256(readFileSync(packageBundlePath)) === sha256(read("data/forensic-dossiers.json")),
  "Python package data matches the published forensic-dossiers.json byte for byte"
);
const abiDefine = nativeHeader.toString("utf8").match(/^#define\s+VERICULL_ABI_VERSION\s+(\d+)u?\s*$/m);
check(
  abiDefine && Number(abiDefine[1]) === doc.native_core.abi_version &&
    nativeHeader.equals(readFileSync(join(PUB, "releases/vericull_core.h"))),
  "Dossier ABI version and downloadable header match the native source header"
);
check(
  nativeSourceSha === doc.native_core.native_source_sha256 &&
    nativeSourceSha === manifest.native_source_sha256,
  "C11/C++17 native_source_sha256 matches forensic-dossiers.json & manifest.json"
);
check(
  manifest.native_source_sha256_formula === 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)' &&
    manifest.native_source_files !== null && typeof manifest.native_source_files === "object" &&
    JSON.stringify(Object.keys(manifest.native_source_files).sort()) ===
      JSON.stringify(["include/vericull_core.h", "native/vericull_core.cpp"]) &&
    manifest.native_source_files["include/vericull_core.h"] === sha256(nativeHeader) &&
    manifest.native_source_files["native/vericull_core.cpp"] === sha256(readFileSync(join(SITE, "native/vericull_core.cpp"))),
  "manifest.json states the native_source_sha256 formula and the per-file SHA-256 of the header and the source on disk"
);
const nativeGbdtDoc = JSON.parse(readFileSync(join(SITE, "native/vericull-gbdt-v4.json"), "utf8"));
const embeddedTreesSha = await modelTreesSha256(doc.router_model);
const nativeTreesSha = await modelTreesSha256(nativeGbdtDoc);
const embeddedCatalogSha = await patternCatalogSha256(doc.pattern_catalog);
const isV41Manifest = doc.signing?.bundle_manifest === BUNDLE_MANIFEST_V4_1;
const expectedTreesSha = isV41Manifest ? doc.signing?.model_trees_sha256 : RELEASE_MODEL_TREES_SHA256;
const expectedCatalogSha = isV41Manifest ? doc.signing?.pattern_catalog_sha256 : RELEASE_PATTERN_CATALOG_SHA256;
check(
  embeddedTreesSha === expectedTreesSha &&
    embeddedCatalogSha === expectedCatalogSha,
  "V1-2: recomputed SHA-256 of embedded router_model trees & pattern_catalog match pinned/signed digests"
);
check(
  gbdtModelSha === manifest.gbdt_model_sha256 &&
    /^[0-9a-f]{64}$/.test(nativeTreesSha) &&
    nativeGbdtDoc.trees.length === 64,
  "native/vericull-gbdt-v4.json SHA-256 and canonical tree digest match manifest.json"
);
check(
  gbdtModelSha === doc.router_model.model_sha256 && nativeTreesSha === embeddedTreesSha,
  "native/vericull-gbdt-v4.json file & tree digests match forensic-dossiers.json embedded router_model"
);
check(
  corpusSha === manifest.benchmark_corpus_sha256,
  "corpus/vericull_benchmark_v4.jsonl SHA-256 matches manifest.json"
);
check(
  doc.router_model.version === "vericull-gbdt-v4-64t" &&
    doc.router_model.trees.length === 64 &&
    doc.router_model.num_features === 36,
  "forensic-dossiers.json embeds untruncated VCSF-36 64-tree GBDT v4 model"
);

for (const [lang, html] of Object.entries(pages)) {
  const trust = block(html, "vc-trust");
  check(trust && trust.bundleSha256 === doc.bundle_sha256, `${lang}: pinned bundleSha256 matches forensic-dossiers.json`);
  check(trust && trust.verifierSha256 === verifierSha, `${lang}: pinned verifierSha256 matches vericull_verify.py`);
  check(trust && trust.nativeSourceSha256 === nativeSourceSha, `${lang}: pinned nativeSourceSha256 matches C++17 source`);
  check(trust && trust.gbdtModelSha256 === gbdtModelSha, `${lang}: pinned gbdtModelSha256 matches vericull-gbdt-v4.json`);
  check(trust && trust.corpusSha256 === corpusSha, `${lang}: pinned corpusSha256 matches vericull_benchmark_v4.jsonl`);
  check(trust && trust.pubKeyHex === doc.signing.public_key_hex, `${lang}: pinned pubKeyHex matches signing.public_key_hex`);
  check(trust && trust.pubKeyFingerprint === doc.signing.public_key_fingerprint_sha256, `${lang}: pinned pubKeyFingerprint matches signing.public_key_fingerprint_sha256`);
  check(html.includes(doc.bundle_sha256), `${lang}: bundle SHA-256 printed in colophon`);
  check(html.includes(verifierSha), `${lang}: vericull_verify.py SHA-256 printed in colophon`);
  check(html.includes(nativeSourceSha), `${lang}: native source SHA-256 printed in colophon`);
  check(html.includes(gbdtModelSha), `${lang}: GBDT v4 model SHA-256 printed in colophon`);
  check(html.includes(doc.signing.public_key_hex), `${lang}: Ed25519 public key printed on page`);
  check(block(html, "vc-strings") !== null, `${lang}: #vc-strings JSON parses cleanly`);
  const disclosure = disclosureStringProblems(block(html, "vc-strings"));
  check(
    disclosure.length === 0,
    `${lang}: #vc-strings carries nonempty editorialScope, claimNoteLabel and sealScope${disclosure.length ? ` (${disclosure.join("; ")})` : ""}`
  );
}

for (const [lang, html] of Object.entries(suitePages)) {
  const meta = block(html, "vc-suite-meta");
  check(
    meta !== null &&
      meta.pubKeyHex === doc.signing.public_key_hex &&
      Object.keys(meta.services || {}).length === 5,
    `${lang}/suite: #vc-suite-meta JSON embeds all 5 services and pinned Ed25519 public key`
  );
}

for (const [lang, html] of Object.entries(pilotPages)) {
  const regStr = block(html, "vc-registry-strings");
  check(
    regStr !== null && typeof regStr.attestRecordedOk === "string",
    `${lang}/pilot: #vc-registry-strings JSON parses cleanly`
  );
}

// 2. Release manifest & /downloads/ SHA-256 parity against real bytes on disk.
const hasV5Manifest = existsSync(join(PUB, "audit/v5-assurance-manifest.json"));
const v5Manifest = hasV5Manifest ? JSON.parse(read("audit/v5-assurance-manifest.json")) : null;

function readTarGzMembers(tarGzBuf) {
  const tar = gunzipSync(tarGzBuf);
  const members = new Map();
  let off = 0;
  while (off + 512 <= tar.length) {
    const hdr = tar.subarray(off, off + 512);
    if (hdr.every((b) => b === 0)) break;
    const rawName = hdr.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const rawPrefix = hdr.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
    const fullName = rawPrefix ? `${rawPrefix}/${rawName}` : rawName;
    const sizeOct = hdr.subarray(124, 136).toString("ascii").replace(/\0.*$/, "").trim();
    const size = sizeOct ? parseInt(sizeOct, 8) : 0;
    const typeFlag = hdr[156];
    off += 512;
    if (typeFlag === 0 || typeFlag === 48) {
      const slash = fullName.indexOf("/");
      const rel = slash >= 0 ? fullName.slice(slash + 1) : fullName;
      members.set(rel, tar.subarray(off, off + size));
    }
    off += Math.ceil(size / 512) * 512;
  }
  return members;
}

for (const [name, entry] of Object.entries(manifest.artifacts)) {
  const diskBuf = readFileSync(join(PUB, entry.path));
  const diskSha = sha256(diskBuf);
  check(
    diskBuf.length === entry.bytes && diskSha === entry.sha256,
    `manifest.json ${name}: disk size (${diskBuf.length} B) and SHA-256 match`
  );
  if (hasV5Manifest && name === "vericull-oss-sdk-v4.tar.gz") {
    const v5SdkBuf = readFileSync(join(PUB, "releases/vericull-oss-sdk-v5.tar.gz"));
    const v5SdkSha = sha256(v5SdkBuf);
    const v5SdkEntry = v5Manifest?.artifacts?.["public/releases/vericull-oss-sdk-v5.tar.gz"];
    check(
      v5SdkEntry && v5SdkBuf.length === v5SdkEntry.bytes && v5SdkSha === v5SdkEntry.sha256
        && dlPages.en.includes(v5SdkSha) && dlPages.ko.includes(v5SdkSha),
      `/downloads/ & /ko/downloads/ print exact SHA-256 for vericull-oss-sdk-v5.tar.gz`
    );
    continue;
  }
  check(
    dlPages.en.includes(entry.sha256) && dlPages.ko.includes(entry.sha256),
    `/downloads/ & /ko/downloads/ print exact SHA-256 for ${name}`
  );
}

// 2b. Binary facts: the record names the published source and file, adds up, and the page prints it as written.
{
  const raw = read("audit/binary-facts.json");
  const facts = JSON.parse(raw);
  const byId = Object.fromEntries(facts.targets.map((t) => [t.id, t]));
  const core = byId["vericull-core"];
  const hex64 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
  check(
    facts.schema === "vericull.binary-facts.v1" && facts.targets.length === 3 && facts.signature.vericull_publisher_key === false,
    "binary-facts.json: v1 schema, three targets, and it does not claim the publisher key"
  );
  check(!/\/(Volumes|Users|private|tmp)\//.test(raw), "binary-facts.json holds no path from the build machine");
  check(
    core.source.native_source_sha256 === nativeSourceSha && nativeSourceSha === manifest.native_source_sha256,
    "binary-facts.json: the Vericull core was built from the native source the manifest publishes"
  );
  const published = readFileSync(join(PUB, "audit", core.binary.file));
  check(
    core.binary.path === `/audit/${core.binary.file}` && published.length === core.binary.bytes && sha256(published) === core.binary.sha256,
    "binary-facts.json: the published libvericull_core.dylib is the file the facts describe"
  );
  check(
    core.build.rebuilt_here.length >= 2 && core.build.rebuilt_here.every((h) => h === core.binary.sha256),
    "binary-facts.json: every recorded rebuild gave the published file"
  );
  const declared = [...nativeHeader.toString("utf8").replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/\b(vericull_\w+)\s*\(/g)].map((m) => m[1]);
  check(
    JSON.stringify([...new Set(declared)].sort()) === JSON.stringify(core.exports),
    "binary-facts.json: exported functions are exactly the functions vericull_core.h declares"
  );
  for (const target of facts.targets) {
    check(hex64(target.binary.sha256) && target.checks.length > 0, `binary-facts.json ${target.id}: binary hash and checks present`);
    check(target.checks.every((c) => c.outcome === "confirmed"), `binary-facts.json ${target.id}: every check is confirmed`);
    if (!target.core.read) {
      check(typeof target.core.why === "string" && !("function_starts" in target.core), `binary-facts.json ${target.id}: unread file carries a reason and no function facts`);
      continue;
    }
    const starts = target.core.function_starts;
    const graded = Object.values(starts.grades).reduce((sum, row) => sum + row.count, 0);
    check(graded === starts.total, `binary-facts.json ${target.id}: grades add up to ${starts.total} function starts`);
    check(
      hex64(target.core.seal) && target.core.engines.every((e) => hex64(e.digest))
        && target.core.repeat.store_intact === true
        && target.core.engines.every((e) => target.core.repeat.engines_said_the_same[e.engine] === (e.status === "ok" ? "same" : "not repeated")),
      `binary-facts.json ${target.id}: sealed, and every engine that ran said the same again`
    );
    check(
      target.core.code.examined_bytes <= target.core.code.text_bytes
        && Object.values(target.core.calls.to_imports_by_symbol).reduce((a, b) => a + b, 0) === target.core.calls.to_imports
        && Object.keys(target.core.calls.to_imports_by_symbol).every((name) => target.imports.includes(name)),
      `binary-facts.json ${target.id}: import calls add up and name only imported symbols`
    );
  }
  const starts = core.core.function_starts;
  const linux = byId["ntsb-forensics-linux"], macos = byId["ntsb-forensics-macos"];
  const printed = {
    en: [`Of ${starts.total} function starts, ${starts.grades.agreed.count} are stated by two or more engines and ${starts.grades.single.count} by one`,
      `${core.core.calls.direct} direct calls; ${core.core.calls.to_imports} calls go to ${Object.keys(core.core.calls.to_imports_by_symbol).length} of its ${core.imports.length} imported symbols`, `has ${macos.core.function_starts.total} function starts`],
    ko: [`함수 시작 ${starts.total}개 가운데 ${starts.grades.agreed.count}개는 둘 이상의 엔진이, ${starts.grades.single.count}개는 한 엔진이`,
      `직접 호출은 ${core.core.calls.direct}건이고, 외부 호출 ${core.core.calls.to_imports}건은 임포트 심볼 ${core.imports.length}개 가운데 ${Object.keys(core.core.calls.to_imports_by_symbol).length}개로 갑니다`, `함수 시작 ${macos.core.function_starts.total}개`],
  };
  for (const [lang, html] of Object.entries(dlPages)) {
    const row = (html.match(/<article class="release-row" id="pkg-binary-facts"[\s\S]*?<\/article>/) || [""])[0];
    check(
      row.includes('href="/audit/binary-facts.json"') && row.includes(`href="${core.binary.path}"`)
        && [core.binary.sha256, core.core.seal, linux.binary.sha256, macos.binary.sha256].every((h) => row.includes(`${h.slice(0, 16)}…`))
        && printed[lang].every((text) => row.includes(text)),
      `${lang}: /downloads/ prints the binary facts as binary-facts.json records them`
    );
  }
}

// 2b'. Running Worker: the record names the Worker's source files as they are on disk, and the page prints it as written.
{
  const raw = read("audit/running-worker.json");
  const running = JSON.parse(raw);
  const hex64 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
  const names = Object.keys(running.sources);
  check(
    running.schema === "vericull.running-worker.v1" && names.includes("src/worker.js") && names.every((name) => !name.includes("node_modules"))
      && !/\/(Volumes|Users|private|tmp)\//.test(raw),
    "running-worker.json: v1 schema, project files only, and no path from the build machine"
  );
  const V4_EVOLVED_WORKER_SOURCES = new Set(["src/worker.js", "src/ntsb.js", "src/token-store.js"]);
  const v4SdkMembers = hasV5Manifest ? readTarGzMembers(readFileSync(join(PUB, manifest.artifacts["vericull-oss-sdk-v4.tar.gz"].path))) : null;
  check(
    names.every((name) => {
      const data = v4SdkMembers && V4_EVOLVED_WORKER_SOURCES.has(name) && v4SdkMembers.has(name)
        ? v4SdkMembers.get(name)
        : readFileSync(join(SITE, name));
      return data.length === running.sources[name].bytes && sha256(data) === running.sources[name].sha256;
    }),
    "running-worker.json: unchanged Worker sources match live disk and evolved v4 sources match pinned vericull-oss-sdk-v4.tar.gz"
  );
  check(
    hex64(running.bundle.sha256) && running.bundle.rebuilt_here.length >= 2 && running.bundle.rebuilt_here.every((h) => h === running.bundle.sha256),
    "running-worker.json: every recorded build gave the same bundle"
  );
  check(
    hex64(running.deployed.script_etag) && running.deployed.versions.length > 0 && running.deployed.versions.every((v) => v.script_etag === running.deployed.script_etag),
    "running-worker.json: every listed deployed version carries the recorded script identifier"
  );
  check(
    running.checks.length === 4 && running.checks.every((c) => c.outcome === "confirmed")
      && running.checks.find((c) => c.id === "sources-are-in-the-sdk").detail.archive_sha256 === manifest.artifacts["vericull-oss-sdk-v4.tar.gz"].sha256,
    "running-worker.json: every check is confirmed, against the SDK archive the manifest publishes"
  );
  const printed = {
    // One listed version cannot be "the same on the last 1 versions": the page then says where the value was read.
    en: [`bundled from ${names.length} source files`,
      running.deployed.versions.length === 1 ? "was read from the 1 deployed version listed in the record" : `same on the last ${running.deployed.versions.length} deployed versions`,
      "not a SHA-256 of the bundle",
      "— Rebuilt Worker bundle (local SHA-256)", "it was not read from Cloudflare", `read on ${running.generated_on}`,
      "does not prove that Cloudflare executes these exact bytes"],
    ko: [`소스 파일 ${names.length}개로 만들며`,
      running.deployed.versions.length === 1 ? "기록에 적힌 배포 버전 1개에서 읽은 값입니다" : `최근 배포 버전 ${running.deployed.versions.length}개에서 같습니다`,
      "묶음의 SHA-256이 아니며",
      "— 재빌드한 Worker 묶음(로컬 SHA-256)", "Cloudflare에서 읽은 값이 아닙니다", `${running.generated_on}에 읽은 배포 버전`,
      "이 값으로 증명되지 않습니다"],
  };
  // The heading names the local rebuild and nothing else: no wording that calls that hash the production bundle,
  // and neither the deployed version id nor Cloudflare's etag inside the heading.
  const overstated = { en: /bundle in production|runs in production/i, ko: /운영 JavaScript 묶음|운영에서 실제로 도는/ };
  const unchanged = running.checks.find((c) => c.id === "deployed-script-unchanged");
  check(
    running.deployed.versions.length !== 1 || (/for the 1 deployed version listed/.test(unchanged.claim) && !/every deployed version/.test(unchanged.claim)),
    "running-worker.json: with one listed version the deployed-script claim does not read as invariance across versions"
  );
  for (const [lang, html] of Object.entries(dlPages)) {
    const row = (html.match(/<article class="release-row" id="pkg-running-worker"[\s\S]*?<\/article>/) || [""])[0];
    check(
      row.includes('href="/audit/running-worker.json"') && [running.bundle.sha256, running.deployed.script_etag].every((h) => row.includes(`${h.slice(0, 16)}…`))
        && printed[lang].every((text) => row.includes(text)),
      `${lang}: /downloads/ prints the running Worker as running-worker.json records it`
    );
    const heading = (row.match(/<h2 class="heading" id="t-running-worker">[\s\S]*?<\/h2>/) || [""])[0];
    const body = row.replace(heading, "");
    check(
      heading.includes(`${running.bundle.sha256.slice(0, 16)}…`) && !heading.includes(running.deployed.script_etag.slice(0, 16))
        && !overstated[lang].test(row)
        && running.deployed.versions.every((v) => body.includes(`${v.version.slice(0, 8)}…`) && !heading.includes(v.version.slice(0, 8)))
        && body.includes(`${running.deployed.script_etag.slice(0, 16)}…`),
      `${lang}: /downloads/ heads the Worker row with the local rebuild hash and prints the deployed version, etag and date apart from it`
    );
    const cli = (html.match(/<article class="release-row" id="pkg-cli"[\s\S]*?<\/article>/) || [""])[0];
    const signing = { en: ["need no external Python package", "require the <code>cryptography</code> package", "<code>SigningProviderError</code>"],
      ko: ["외부 Python 패키지가 필요 없습니다", "<code>cryptography</code> 패키지가 설치돼 있어야 합니다", "<code>SigningProviderError</code>"] };
    check(
      signing[lang].every((text) => cli.includes(text)) && ["keygen", "sign", "--key-file"].every((name) => cli.includes(`<code>${name}</code>`)),
      `${lang}: /downloads/ separates stdlib-only verification from signing, which needs the cryptography package`
    );
  }
}

// 2d. Phase 3 + Phase 4 Assurance, External Oracles, Full-Reseal Controls, Signed Manifest & H-00 Audit.
{
  const auditFiles = [
    "audit/assurance-manifest.json",
    "audit/h00-audit-report.json",
    "audit/external-oracles-report.json",
    "audit/oracle-neg-controls.json",
    "audit/formal-verification-report.json",
    "audit/phase6-formal-vva-report.json",
    "audit/adversarial-benchmark-report.json",
    "audit/phase5-calibration-report.json",
    "audit/phase7-spub-report.json",
    "audit/phase8-minimax-report.json",
    "audit/merkle-dossier.json",
    "audit/phase9-cleanroom-merkle-report.json",
    "audit/phase10-diversity-sbom-report.json",
    "audit/phase11-binary-formal-report.json",
    "audit/phase12-fuzzing-report.json",
    "audit/phase13-containment-report.json",
    "audit/phase14-capability-report.json",
    "audit/attestation-chain.json",
    "audit/sbom-cyclonedx.json",
    "audit/sbom-spdx.json",
    "audit/audit-defect-ledger.json",
    "audit/assurance-matrix.json",
    "audit/cloud-runs.json",
  ];
  const raws = Object.fromEntries(auditFiles.map((f) => [f, read(f)]));
  const docs = Object.fromEntries(auditFiles.map((f) => [f, JSON.parse(raws[f])]));
  // L-02: Inspect decoded JSON strings (JSON.stringify keeps decoded Unicode) as well as raw files.
  check(
    auditFiles.every((f) => {
      const decoded = JSON.stringify(docs[f]);
      return !/\/(Volumes|Users|private|tmp)\//.test(raws[f]) && !/\/(Volumes|Users|private|tmp)\//.test(decoded)
        && !/[\u2013\u2014]/.test(raws[f]) && !/[\u2013\u2014]/.test(decoded);
    }),
    "Phase 3+4 audit JSON files hold no build-machine paths and no em/en dashes (raw and decoded)"
  );
  const aman = docs["audit/assurance-manifest.json"];
  const h00 = docs["audit/h00-audit-report.json"];
  const ext = docs["audit/external-oracles-report.json"];
  const neg = docs["audit/oracle-neg-controls.json"];
  const formal = docs["audit/formal-verification-report.json"];
  const adv = docs["audit/adversarial-benchmark-report.json"];
  const ledger = docs["audit/audit-defect-ledger.json"];
  const assurance = docs["audit/assurance-matrix.json"];
  const cloud = docs["audit/cloud-runs.json"];
  const kitPath = join(PUB, "releases/vericull-witness-kit-v4.tar.gz");
  const kitSha = existsSync(kitPath) ? sha256(readFileSync(kitPath)) : "";

  check(
    h00.schema === "vericull.h00-audit.v1" && h00.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && h00.composite_score === "none" && h00.human_auditor_decision === null
      && h00.machine_gate_verdict === "REQUIRES_HUMAN_AUDIT"
      && h00.manifesto_anchor?.ko === "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
      && Object.keys(h00.pillars || {}).length === 7,
    "h00-audit-report.json: v1 schema, 7 non-aggregated pillars, NOT_ACCREDITED_DRY_LAB_ONLY, Manifesto anchor intact"
  );
  check(
    Object.entries(h00.bound_artifacts_sha256 || {}).every(
      ([rel, digest]) => existsSync(join(SITE, rel)) && sha256(readFileSync(join(SITE, rel))) === digest
    ),
    "h00-audit-report.json: every bound artifact SHA-256 matches disk"
  );
  check(
    aman.schema === "vericull.assurance-manifest.v1"
      && aman.signing?.signature_tier === "SIGNED_RELEASE_KEY"
      && aman.signing?.key_scope === "configured_signer"
      && aman.signing?.public_key_hex === manifest.ed25519_public_key_hex
      && Object.keys(aman.artifacts || {}).length === 37
      && Object.entries(aman.artifacts || {}).every(([rel, entry]) => {
        const p = join(SITE, rel);
        if (!existsSync(p)) return false;
        const b = readFileSync(p);
        return b.length === entry.bytes && sha256(b) === entry.sha256;
      }),
    "assurance-manifest.json: SIGNED_RELEASE_KEY under pinned publisher key, all 37 bound artifacts match disk"
  );
  const p5 = docs["audit/phase5-calibration-report.json"];
  check(
    p5.schema === "vericull.phase5-calibration-redteam.v1"
      && p5.dataset?.case_count === 512
      && p5.parity?.decision_divergences === 0
      && p5.parity?.sarif_comparison_scope === "complete_unfiltered_candidates_verbatim_including_optional_s3_s4_passes"
      && p5.summary?.non_blind_spot_contract?.matched_expected_outcome === 448
      && p5.summary?.non_blind_spot_contract?.mismatched_expected_outcome === 0
      && p5.known_limitations?.counted_in_all_passed === false
      && p5.known_limitations?.blind_spot_miss_count === 64
      && p5.calibration_4se?.calibration_gate_pass === true
      && p5.calibration_4se?.analytical_prob_accuracy?.pass === true
      && Array.isArray(p5.negative_controls) && p5.negative_controls.length === 5
      && p5.negative_controls.every((c) => c.caught === true),
    "phase5-calibration-report.json: 512 cases (448/448 non-blind contract conformance, 64/64 disclosed blind spots + RT-12-64 erratum), synthetic 2-tree 4*SE + Poisson-Binomial pass, 0 decision divergences, 5/5 controls"
  );
  const p7 = docs["audit/phase7-spub-report.json"];
  check(
    p7.schema === "vericull.phase7-spub-empirical.v1"
      && p7.native_source_sha256 === manifest.native_source_sha256
      && p7.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p7.composite_score === "none"
      && p7.human_auditor_decision === null
      && p7.field_exploit_execution === 0
      && p7.summary?.total_cases === 72
      && p7.summary?.non_blind_spot_matched === 64
      && p7.summary?.disclosed_blind_spot_misses === 8
      && p7.summary?.patched_hallucinations_culled === 24
      && p7.summary?.source_only_promoted_to_impact === 0
      && p7.known_limitations?.counted_in_all_passed === false
      && p7.parity?.decision_divergences === 0
      && p7.parity?.max_prob_bits_ulp_delta === 0
      && Array.isArray(p7.negative_controls) && p7.negative_controls.length === 4
      && p7.negative_controls.every((c) => c.caught === true),
    "phase7-spub-report.json: 72 pre-committed S-PUB cases (64/64 non-blind, 24/24 patched culled, 0/16 source-only impact, 8/8 disclosed refactored-patch blind spots), 0 divergences, 4/4 controls"
  );
  const p8 = docs["audit/phase8-minimax-report.json"];
  check(
    p8.schema === "vericull.phase8-minimax-counterexamples.v1"
      && p8.native_source_sha256 === manifest.native_source_sha256
      && p8.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p8.composite_score === "none"
      && p8.human_auditor_decision === null
      && p8.field_exploit_execution === 0
      && p8.summary?.surfaces_searched === 5
      && p8.summary?.counterexamples_total === 16
      && p8.summary?.counterexamples_verified_live === 16
      && p8.summary?.blind_spot_counterexamples === 7
      && p8.summary?.gbdt_logits_minimax_scanned === 8195
      && p8.summary?.wilson_binary32_disagreements_proven === 110
      && p8.parity?.atomic_probes_checked === 28
      && p8.parity?.decision_divergences === 0
      && Array.isArray(p8.negative_controls) && p8.negative_controls.length === 4
      && p8.negative_controls.every((c) => c.caught === true),
    "phase8-minimax-report.json: 5 Counter-ASI surfaces (S1/S2 exhaustive scans + S3-S5 targeted probes), 16/16 proof-carrying counterexamples (7 blind spots incl LIM-12), 28 probes, 0 divergences, 4/4 controls"
  );
  const merkle = docs["audit/merkle-dossier.json"];
  check(
    merkle.schema === "vericull.merkle-dossier.v1"
      && merkle.native_source_sha256 === manifest.native_source_sha256
      && merkle.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && merkle.composite_score === "none"
      && merkle.human_auditor_decision === null
      && merkle.field_exploit_execution === 0
      && merkle.cve_2012_2459_odd_leaf_duplication_prevented === true
      && merkle.leaf_count === 42
      && Array.isArray(merkle.leaves) && merkle.leaves.length === 42
      && /^[0-9a-f]{64}$/.test(merkle.merkle_root_sha256 || ""),
    "merkle-dossier.json: RFC 6962 Section 2.1 binary SHA-256 Merkle tree (42 non-circular leaves, zero odd-leaf duplication)"
  );
  const p9 = docs["audit/phase9-cleanroom-merkle-report.json"];
  check(
    p9.schema === "vericull.phase9-cleanroom-merkle.v1"
      && p9.native_source_sha256 === manifest.native_source_sha256
      && p9.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p9.composite_score === "none"
      && p9.human_auditor_decision === null
      && p9.field_exploit_execution === 0
      && p9.cleanroom_source?.isolation_verified === true
      && p9.cleanroom_source?.repo_headers_count === 0
      && p9.cleanroom_source?.compiler_mm_user_headers_count === 0
      && p9.cleanroom_source?.compiler_m_repo_deps_count === 0
      && p9.cleanroom_source?.sanitized_env_build === true
      && p9.cleanroom_source?.pedantic_c11_verified === true
      && p9.scope_boundary?.three_runtime_upstream_divergences === 0
      && p9.scope_boundary?.python_vs_js_feature_flag_divergences === 0
      && p9.summary?.fnv_splitmix_vectors_checked === 6
      && p9.summary?.fnv_splitmix_divergences === 0
      && p9.summary?.wilson_pairs_checked === 124
      && p9.summary?.wilson_external_o2_quorum_matches === 14
      && p9.summary?.wilson_quorum_divergences === 0
      && p9.summary?.adjudication_cases_checked === 77
      && p9.summary?.adjudication_decision_divergences === 0
      && p9.summary?.adjudication_seal_divergences === 0
      && p9.summary?.adjudication_aux_output_divergences === 0
      && p9.summary?.vcr02_malformed_models_rejected === 6
      && p9.summary?.merkle_leaves === 42
      && p9.summary?.merkle_inclusion_proofs_verified === 42
      && p9.merkle_transparency_dossier?.merkle_root_sha256 === merkle.merkle_root_sha256
      && Array.isArray(p9.negative_controls) && p9.negative_controls.length === 4
      && p9.negative_controls.every((c) => c.caught === true),
    "phase9-cleanroom-merkle-report.json: isolated ISO C11 clean-room verifier (0 repo headers, 77 adjudications, 124 Wilson, 6 FNV/SplitMix, 6 VC-R02, 0 divergences) + 42-leaf RFC 6962 Merkle dossier, 4/4 controls"
  );
  const p10 = docs["audit/phase10-diversity-sbom-report.json"];
  const cdx = docs["audit/sbom-cyclonedx.json"];
  const spdx = docs["audit/sbom-spdx.json"];
  check(
    p10.schema === "vericull.phase10-diversity-sbom.v1"
      && p10.native_source_sha256 === manifest.native_source_sha256
      && p10.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p10.composite_score === "none"
      && p10.human_auditor_decision === null
      && p10.field_exploit_execution === 0
      && p10.summary?.local_opt_builds_verified === 3
      && p10.live_local_multi_opt_diversity?.all_opt_case_digests_identical === true
      && p10.live_local_multi_opt_diversity?.all_opt_wilson_digests_identical === true
      && p10.live_local_multi_opt_diversity?.all_opt_vcr02_rejected_6 === true
      && p10.summary?.recorded_linux_compiler_builds === 4
      && p10.summary?.recorded_linux_cleanroom_builds === 3
      && p10.summary?.rust_ffi_verified === true
      && p10.summary?.total_divergences === 0
      && p10.summary?.sbom_components_verified === 20
      && p10.summary?.npm_runtime_dependencies === 0
      && p10.summary?.python_runtime_dependencies === 0
      && p10.summary?.slsa_achieved_level === "SLSA_BUILD_L1"
      && p10.slsa_provenance_boundary?.claimed_hosted_builder_l2_l3 === false
      && p10.slsa_provenance_boundary?.limitation_ref === "LIM-03-SLSA-HOSTED-BUILDER"
      && p10.cross_isa_parity?.case_digest_bit_exact_match === true
      && p10.cross_isa_parity?.wilson_digest_bit_exact_match === true
      && cdx.bomFormat === "CycloneDX" && cdx.specVersion === "1.5"
      && !("timestamp" in (cdx.metadata || {}))
      && Array.isArray(cdx.components) && cdx.components.length === 20
      && spdx.spdxVersion === "SPDX-2.3" && spdx.dataLicense === "CC0-1.0"
      && Array.isArray(spdx.packages) && spdx.packages.length === 3
      && spdx.packages.some((pkg) => pkg.SPDXID === "SPDXRef-Package-vericull-oss-sdk-v4" && /^[0-9a-f]{40}$/.test(pkg.packageVerificationCode?.packageVerificationCodeValue || ""))
      && Array.isArray(spdx.files) && spdx.files.length === 20
      && Array.isArray(p10.negative_controls) && p10.negative_controls.length === 4
      && p10.negative_controls.every((c) => c.caught === true),
    "phase10-diversity-sbom-report.json + CycloneDX 1.5 / SPDX 2.3 SBOMs: 3 live opt builds + 4 Linux compilers + Rust FFI bit-exact cross-ISA, 20 components across 3 SPDX packages (incl. 35-member SDK archive Annex D PVC), 0 runtime deps, SLSA L1 (LIM-03), 4/4 controls"
  );
  const p11 = docs["audit/phase11-binary-formal-report.json"];
  check(
    p11.schema === "vericull.phase11-binary-formal.v1"
      && p11.native_source_sha256 === manifest.native_source_sha256
      && p11.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p11.composite_score === "none"
      && p11.human_auditor_decision === null
      && p11.field_exploit_execution === 0
      && p11.summary?.llvm_ir_modules_verified === 2
      && p11.summary?.angr_clean_probes_passed === 3
      && p11.summary?.angr_mutant_counterexample_synthesized === true
      && p11.recorded_linux_x86_64_llvm_angr?.angr_symbolic?.angr_version === "10.0.7"
      && p11.summary?.abi_exports_verified === 11
      && p11.summary?.banned_dynamic_imports_found === 0
      && p11.summary?.selftest_bounds_rc === 0
      && p11.summary?.z3_qfbv_theorems_proven === 4
      && p11.live_local_binary_and_smt?.angr_r315_counterexample_clean_binary_rc === -2
      && Array.isArray(p11.negative_controls) && p11.negative_controls.length === 4
      && p11.negative_controls.every((c) => c.caught === true),
    "phase11-binary-formal-report.json: LLVM IR 2/2, angr 10.0.7 x86-64 ELF 3/3 clean + R3-15 mutant counterexample replayed cross-ISA (-2 vs >=0), 11/11 ABI exports, 0/7 banned imports, 4/4 Z3 QF_BV, 4/4 controls"
  );
  const p12 = docs["audit/phase12-fuzzing-report.json"];
  check(
    p12.schema === "vericull.phase12-fuzzing.v1"
      && p12.native_source_sha256 === manifest.native_source_sha256
      && p12.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p12.composite_score === "none"
      && p12.human_auditor_decision === null
      && p12.field_exploit_execution === 0
      && p12.summary?.linux_libfuzzer_targets === 3
      && p12.summary?.linux_libfuzzer_total_execs === 20897933
      && p12.summary?.linux_aflpp_execs === 104961
      && p12.summary?.linux_crashes_and_hangs === 0
      && p12.summary?.local_asan_diff_fuzz_inputs === 1024
      && p12.summary?.local_asan_gbdt_malformed_rejected === 256
      && p12.summary?.local_asan_parser_fuzz_inputs === 256
      && p12.live_local_asan_diff_fuzzing?.asan_ubsan_cleanroom_parser_responses_verified === 256
      && p12.live_local_asan_diff_fuzzing?.asan_ubsan_cleanroom_parser_unknown_cmds === 0
      && p12.summary?.differential_divergences === 0
      && p12.recorded_linux_x86_64_fuzzing?.libfuzzer?.crash_injection_control_caught === true
      && p12.recorded_linux_x86_64_fuzzing?.aflpp?.crash_injection_control_caught === true
      && Array.isArray(p12.negative_controls) && p12.negative_controls.length === 4
      && p12.negative_controls.every((c) => c.caught === true),
    "phase12-fuzzing-report.json: libFuzzer 20,897,933 execs (3 targets, 0 crashes), AFL++ 104,961 execs (0 crashes/hangs, crash control caught), live local ASan+UBSan 1,024 diff-fuzz + 256 GBDT + 256 C11 parser (0 divergences), 4/4 controls"
  );
  const p13 = docs["audit/phase13-containment-report.json"];
  check(
    p13.schema === "vericull.phase13-containment.v1"
      && p13.native_source_sha256 === manifest.native_source_sha256
      && p13.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p13.composite_score === "none"
      && p13.human_auditor_decision === null
      && p13.field_exploit_execution === 0
      && p13.summary?.local_egress_blocked === true
      && p13.summary?.linux_netns_egress_blocked === true
      && p13.summary?.local_drills_contained === 7
      && p13.summary?.linux_drills_contained === 7
      && p13.summary?.auto_executed_actions === 0
      && p13.recorded_linux_x86_64_netns_witness?.egress_blocked === true
      && p13.recorded_linux_x86_64_netns_witness?.egress_errno === 101
      && Array.isArray(p13.negative_controls) && p13.negative_controls.length === 4
      && p13.negative_controls.every((c) => c.caught === true),
    "phase13-containment-report.json: live local Seatbelt zero-egress + recorded Linux unshare --net (errno 101), 7/7 drills contained on both, auto_executed=0, 4/4 controls"
  );
  const p14 = docs["audit/phase14-capability-report.json"];
  const wasmPath = join(PUB, "audit/vericull-zero-cap.wasm");
  const wasmBytes = existsSync(wasmPath) ? readFileSync(wasmPath) : null;
  check(
    p14.schema === "vericull.phase14-capability.v1"
      && p14.native_source_sha256 === manifest.native_source_sha256
      && p14.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p14.composite_score === "none"
      && p14.human_auditor_decision === null
      && p14.field_exploit_execution === 0
      && Boolean(wasmBytes) && wasmBytes.length === 5017
      && sha256(wasmBytes) === "d6238ced3868d7d0fab9de72fc71a170abf92075ccdd3147747083ad645ef36e"
      && p14.live_zero_cap_wasm_replay?.wasm_sha256 === sha256(wasmBytes)
      && p14.live_zero_cap_wasm_replay?.import_count === 0
      && p14.live_zero_cap_wasm_replay?.import_section_present === false
      && p14.summary?.tcb_files_inventoried === 6
      && p14.summary?.tcb_external_runtime_dependencies === 0
      && p14.summary?.seccomp_allowlisted_syscalls === 17
      && p14.summary?.seccomp_sigsys_controls_killed === 3
      && p14.summary?.wasm_import_count === 0
      && p14.summary?.wasm_adjudications_checked === 77
      && p14.summary?.wasm_wilson_pairs_checked === 124
      && p14.summary?.wasm_vcr02_rejected === 6
      && p14.summary?.wasm_divergences === 0
      && Array.isArray(p14.negative_controls) && p14.negative_controls.length === 4
      && p14.negative_controls.every((c) => c.caught === true),
    "phase14-capability-report.json & vericull-zero-cap.wasm: 6-file TCB (0 ext deps), Linux seccomp-bpf 17-syscall + 3/3 SIGSYS, 0-import WASM32 (77 adjudications, 124 Wilson, 6 VC-R02, 0 divergences), 4/4 controls"
  );
  const p15 = docs["audit/attestation-chain.json"];
  check(
    p15.schema === "vericull.attestation-chain.v1"
      && p15.ledger_alignment === "riscon-audit-ledger/v1-compatible"
      && p15.native_source_sha256 === manifest.native_source_sha256
      && p15.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p15.composite_score === "none"
      && p15.is_human_approval === false
      && p15.human_auditor_decision === null
      && p15.field_exploit_execution === 0
      && p15.entry_count === 16
      && Array.isArray(p15.entries) && p15.entries.length === 16
      && p15.entries[0]?.prev_entry_sha256 === "0".repeat(64)
      && p15.entries[11]?.entry_sha256 === "97bdaf3d7d7c3368c0b87b4ec7b93e24da88f4758997c58530a22af56c0ea065"
      && p15.entries[12]?.epoch_id === "P16-UNIFIED-PROTOCOL"
      && p15.entries[12]?.prev_entry_sha256 === "97bdaf3d7d7c3368c0b87b4ec7b93e24da88f4758997c58530a22af56c0ea065"
      && p15.entries[12]?.entry_sha256 === "6e7128cd51ca559ef5870673674f506cdae92866a3d31f97c430933a746dc709"
      && p15.entries[13]?.epoch_id === "P16-KO-PROSE-FONT-RESEAL"
      && p15.entries[13]?.prev_entry_sha256 === "6e7128cd51ca559ef5870673674f506cdae92866a3d31f97c430933a746dc709"
      && p15.entries[13]?.entry_sha256 === "c6397416bd6c19d12b6b28eb87fe0651823e387cd81c352521ca65e6d665c8cc"
      && p15.entries[14]?.epoch_id === "P16-KO-PROSE-R2-RESEAL"
      && p15.entries[14]?.prev_entry_sha256 === "c6397416bd6c19d12b6b28eb87fe0651823e387cd81c352521ca65e6d665c8cc"
      && p15.entries[14]?.entry_sha256 === "8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041"
      && p15.entries[15]?.epoch_id === "P16-PUBLIC-REDACTION-RESEAL"
      && p15.entries[15]?.prev_entry_sha256 === "8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041"
      && p15.entries[15]?.entry_sha256 === "854ca9224d20f5345deacec184cf38933b4cabd02b151c5936f23915c2ddf6d4"
      && p15.entries.every((e, i) => e.ledger_seq === i + 1 && e.is_human_approval === false && e.human_auditor_decision === null)
      && p15.signing?.signature_tier === "SIGNED_RELEASE_KEY"
      && p15.signing?.public_key_hex === manifest.ed25519_public_key_hex
      && Array.isArray(p15.negative_controls) && p15.negative_controls.length === 4
      && p15.negative_controls.every((c) => c.caught === true),
    "attestation-chain.json: Ed25519-signed 16-epoch append-only riscon-audit-ledger/v1-compatible log (Epochs 1..15 preserved verbatim + Epoch 16 P16-PUBLIC-REDACTION-RESEAL, is_human_approval=false, human_auditor_decision=null, 4/4 controls)"
  );
  const protoPath = join(SITE, "docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md");
  const protoText = existsSync(protoPath) ? readFileSync(protoPath, "utf8") : "";
  const protoSha = existsSync(protoPath) ? sha256(readFileSync(protoPath)) : "";
  const protoLeaf = (merkle.leaves || []).find((l) => l.path === "docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md");
  check(
    Boolean(protoText)
      && protoText.includes("하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다.")
      && protoText.includes("One human audits one ASI. What leads is existence, not capability.")
      && protoText.includes("NOT_ACCREDITED_DRY_LAB_ONLY")
      && protoText.includes('composite_score: "none"')
      && protoText.includes("human_auditor_decision: null")
      && protoText.includes("field_exploit_execution: 0")
      && !protoText.includes("\u2014") && !protoText.includes("\u2013")
      && !["/Volumes/", "/Users/", "/private/", "/tmp/"].some((m) => protoText.includes(m))
      && protoLeaf?.file_sha256 === protoSha
      && p15.entries[12]?.artifacts?.["docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md"]?.sha256 === protoSha
      && h00.pillars?.P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST?.phase16_protocol_sha256 === protoSha,
    "VERICULL-AUDIT-PROTOCOL-v1.md: verbatim Manifesto anchor, zero dashes/host paths, SHA-256 bound across Merkle leaf, attestation Epoch 13, H-00 P7, and 37-artifact signed manifest"
  );
  check(
    ext.schema === "vericull.external-oracles-report.v1"
      && ext.native_source_sha256 === manifest.native_source_sha256
      && ext.oracles_passed === 6 && ext.oracles_total === 6
      && ext.checks_total >= 57 && ext.checks_passed === ext.checks_total
      && Boolean(ext.expectation_basis_counts?.published_standard_vector)
      && Boolean(ext.expectation_basis_counts?.internal_specification_contract)
      && ext.total_divergences === 0 && ext.js_runtime_included === true,
    "external-oracles-report.json: 6/6 reference oracle suites (external vectors + internal contracts tagged per check), 57/57 checks, 0 divergences"
  );
  check(
    neg.schema === "vericull.oracle-neg-controls.v1"
      && neg.controls_caught === 9 && neg.controls_total === 9
      && neg.full_reseal_controls_caught === 8 && neg.full_reseal_controls_total === 8
      && neg.runtime_mutation_breakdown?.three_runtime_cpp_py_js_full_reseal === 5
      && neg.runtime_mutation_breakdown?.two_runtime_py_js_full_reseal === 3
      && neg.runtime_mutation_breakdown?.single_runtime_cpp_only === 1
      && neg.single_runtime_controls_caught === 1 && neg.diagonal_6x6_exact === true,
    "oracle-neg-controls.json: 9/9 caught (5 three-runtime + 3 two-runtime full-reseal + 1 single-runtime), exact 6x6 diagonal selectivity"
  );
  check(
    formal.schema === "vericull.formal-verification.v1"
      && formal.native_source_sha256 === manifest.native_source_sha256
      && formal.summary.status === "PASS"
      && formal.summary.cbmc_properties_failed === 0 && formal.summary.cbmc_properties_checked >= 159
      && formal.summary.cbmc_unwind_properties_failed === 0
      && formal.summary.z3_theorems_proven === 7
      && formal.summary.asan_ubsan_vectors >= 2048
      && formal.summary.negative_controls_caught === formal.summary.negative_controls_total
      && formal.summary.negative_controls_total === 13,
    "formal-verification-report.json: CBMC (0 .unwind., 4 targeted controls), Z3 (7 theorems + 7 controls), Clang ASan+UBSan (2 live source controls) pass against manifest native_source_sha256"
  );
  const p6 = docs["audit/phase6-formal-vva-report.json"];
  check(
    p6.schema === "vericull.phase6-formal-vva.v1"
      && p6.native_source_sha256 === manifest.native_source_sha256
      && p6.provenance?.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && p6.provenance?.composite_score === "none"
      && p6.provenance?.human_auditor_decision === null
      && p6.summary?.invariants_traced === 10
      && p6.summary?.cbmc_unwind_properties_failed === 0
      && p6.summary?.cbmc_targeted_controls_caught === 4
      && p6.summary?.total_mechanized_controls_caught === 13
      && Array.isArray(p6.negative_controls) && p6.negative_controls.length === 3
      && p6.negative_controls.every((c) => c.caught === true),
    "phase6-formal-vva-report.json: 10 traced invariants, 0 CBMC .unwind., 13/13 mechanized controls, 3/3 VV&A controls, honest LIM-05/07/08 boundaries"
  );
  check(
    adv.schema === "vericull.adversarial-benchmark.v1"
      && adv.native_source_sha256 === manifest.native_source_sha256
      && adv.dataset.case_count === 256 && adv.dataset.precommit_blob_matches_worktree === true
      && adv.parity.divergences === 0
      && adv.non_blind_spot_misses.length === 0
      && adv.blind_spot_misses.length === 32
      && adv.negative_controls.length >= 2 && adv.negative_controls.every((n) => n.caught === true),
    "adversarial-benchmark-report.json: pre-committed 256 cases, 0 runtime divergences, 32 blind spots honestly disclosed, tamper controls caught"
  );
  check(
    ledger.schema === "vericull.audit-defect-ledger.v1" && ledger.defects.length >= 7 && ledger.open_limitations.length >= 7
      && assurance.schema === "vericull.assurance-matrix.v1" && assurance.accreditation_status === "NOT_ACCREDITED_DRY_LAB_ONLY"
      && assurance.field_exploit_execution === 0 && assurance.composite_score === "none",
    "audit-defect-ledger.json and assurance-matrix.json: non-inflated dry-lab standing and open limitations intact"
  );
  check(
    cloud.schema === "vericull.cloud-runs.v2"
      && Boolean(kitSha) && cloud.pinned_witness_kit_sha256 === kitSha
      && cloud.pinned_sdk_sha256 === manifest.artifacts["vericull-oss-sdk-v4.tar.gz"].sha256
      && cloud.pinned_native_source_sha256 === manifest.native_source_sha256
      && ((cloud.runs.length === 0 && cloud.status === "PENDING_LIVE_CLOUD_WITNESS")
        || (cloud.runs.length >= 2 && cloud.status === "MATCH" && cloud.runs.every((r) =>
          r.schema === "vericull.cloud-witness.v2" && r.verdict === "MATCH" && r.witness_kit_sha256 === kitSha
            && r.sdk_archive_verified_directly === true
            && r.observed_sdk_archive_sha256 === cloud.pinned_sdk_sha256
            && r.kit_sha256sums_verified === 12
            && r.js_runtime_verified === false && r.cbmc_executed_on_witness === false
            && r.asan_r315_build_ok === true && r.ed25519_clean_baseline_ok === true
            && r.external_oracles_passed === 6 && r.oracle_neg_controls_caught === 9 && r.diagonal_6x6_exact === true
            && r.asan_ubsan_ok === true && r.adversarial_256_divergences === 0 && r.tamper_controls_caught === 2))),
    "cloud-runs.json: v2 schema, direct SDK archive hash verification, exact kit file count (12), and honest flags"
  );
  check(
    /\/audit\/\*\.json\n[\s\S]*?Content-Type: application\/json; charset=utf-8/.test(headers),
    "_headers: serves /audit/*.json as application/json; charset=utf-8"
  );
  for (const [lang, html] of Object.entries(dlPages)) {
    const row = (html.match(/<article class="release-row" id="pkg-h00-assurance"[\s\S]*?<\/article>/) || [""])[0];
    const langScopeOk = lang === "ko"
      ? row.includes("호스팅 빌더 미주장") && row.includes("기대 결과와 불일치") && row.includes("외부 참조와 내부 계약을 포함한") && row.includes("O2는 공개 Wilson 공식과 Vericull 내부 정족수 정책을 함께 검증") && row.includes("3런타임 동시 5건 + 2런타임 동시 3건 + C++17 단독 1건") && row.includes("6x6 대각 일치") && row.includes(String(adv.parity.core_cases_three_runtimes)) && row.includes(String(adv.parity.suite_cases_two_runtimes))
      : row.includes("no hosted builder claimed") && row.includes("blind-spot misses") && row.includes("external published vectors and internal specification contracts") && row.includes("O2 pairs the published Wilson formula with Vericull's internal quorum policy") && row.includes("5 three-runtime full-reseal + 3 two-runtime full-reseal + 1 C++17-only") && row.includes("strict 6x6 diagonal matrix") && row.includes(String(adv.parity.core_cases_three_runtimes)) && row.includes(String(adv.parity.suite_cases_two_runtimes));
    check(
      row.includes(h00.accreditation_status) && row.includes(adv.precommit_git_sha.slice(0, 10))
        && row.includes(ext.precommit_git_sha.slice(0, 10))
        && row.includes(aman.signing.signature_tier)
        && row.includes(String(formal.summary.cbmc_properties_checked))
        && row.includes(String(formal.summary.wilson_binary32_vs_rational_disagreements))
        && langScopeOk
        && auditFiles.every((f) => row.includes(`href="/${f}"`))
        && row.includes('href="/audit/vericull-zero-cap.wasm"')
        && row.includes('href="/releases/vericull-witness-kit-v4.tar.gz"')
        && row.includes('href="/releases/vericull-refutation-kit-20261123-20674f12.tar.gz"')
        && !/[\u2013\u2014]/.test(row),
      `${lang}: /downloads/ prints the 7-pillar H-00 assurance block with live verified numbers, EN/KO parity scope disclosures, and links all 13 /audit/*.json records plus witness and refutation kits`
    );
  }
}

// 2c. Vericull Domain: either the engine bundle is installed whole and the page states what its contract
//     requires, or neither the pages nor a link to them exist.
{
  const domainPages = ["domainre/index.html", "ko/domainre/index.html"];
  const domainCsp = (path) => (headers.split(/\n(?=\S)/).find((rule) => rule.startsWith(`${path}\n`)) || "");
  check(
    ["/domainre/*", "/ko/domainre/*", "/cases/*", "/ko/cases/*"].every((path) => {
      const rule = domainCsp(path);
      return rule.includes("! Content-Security-Policy") && rule.includes("script-src 'self' 'wasm-unsafe-eval'") && rule.includes("worker-src 'self'")
        && rule.includes("default-src 'self'") && rule.includes("connect-src 'self'") && !rule.includes("unsafe-inline") && !/'unsafe-eval'/.test(rule);
    }) && headers.split(/\n(?=\S)/)[0].includes("worker-src 'none'"),
    "_headers: only /domainre/ and /cases/ pages may run WebAssembly and a same-origin worker; the rest of the site keeps worker-src 'none'"
  );
  {
    const wasmManifest = JSON.parse(read("cases/engines/SOURCE.json"));
    const expectedFiles = Object.entries(wasmManifest.artifacts || {});
    check(
      expectedFiles.length === 8 && expectedFiles.every(([name, meta]) => {
        const bytes = readFileSync(join(PUB, "cases/engines", name));
        return bytes.length === meta.bytes && sha256(bytes) === meta.sha256;
      }),
      "WSTiger WASM lab: all 8 compiled .wasm/.mjs artifacts (Core 24 v6.8, Core 21, Core 21 Rev 3, Core 22) match SOURCE.json SHA-256 digests"
    );
    const expectedDatasets = Object.entries(wasmManifest.public_datasets || {});
    check(
      expectedDatasets.length >= 1 && expectedDatasets.every(([name, meta]) => {
        const bytes = readFileSync(join(PUB, "cases/engines", name));
        return meta.redistribution === "ok" && bytes.length === meta.bytes && sha256(bytes) === meta.sha256;
      }) && !existsSync(join(PUB, "cases/engines/returns.csv")) && !existsSync(join(PUB, "cases/engines/ticks_u64.bin")),
      "WSTiger WASM lab: public dataset digests match SOURCE.json with redistribution=ok and zero unverified real-line-v1 files"
    );
    const wrappers = Object.entries(wasmManifest.wrapper_source_sha256 || {});
    const jsDemos = Object.entries(wasmManifest.js_reference_demos || {});
    check(
      wrappers.length === 4 && wrappers.every(([, hex]) => /^[0-9a-f]{64}$/.test(hex))
        && jsDemos.length === 1 && jsDemos.every(([, meta]) => {
          const rel = meta.path.replace(/^\//, "");
          const bytes = readFileSync(join(PUB, rel));
          return bytes.length === meta.bytes && sha256(bytes) === meta.sha256;
        }),
      "WSTiger WASM lab: SOURCE.json pins all 4 wrapper source SHA-256 digests and matches JS reference demo digest on disk"
    );
  }
  {
    // Directive 15 (S-20261206-2860): web-exposed name is wstiger-cpp-kernels; the former name must not reappear.
    const d15 = ["cases/index.html", "ko/cases/index.html", "cases/engines/SOURCE.json"].map((rel) => read(rel));
    check(
      d15.every((text) => !text.includes("riscon-cpp-kernels"))
        && d15.every((text) => text.includes("wstiger-cpp-kernels-public"))
        && d15.slice(0, 2).every((text) => text.includes('href="https://github.com/RISCON-Labs/wstiger-cpp-kernels-public"')),
      "Directive 15: /cases/ (EN/KO) and SOURCE.json carry 0 'riscon-cpp-kernels' and name RISCON-Labs/wstiger-cpp-kernels-public"
    );
  }
  const domainScript = read("scripts/domain.js");
  check(
    !/innerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/.test(domainScript)
      && [...domainScript.matchAll(/\bfetch\(/g)].length === 1 && domainScript.includes('fetch(new URL("manifest.json", ENGINE)')
      && !/XMLHttpRequest|sendBeacon|WebSocket|https?:\/\//.test(domainScript),
    "domain.js: writes text only, and its one request is the engine manifest on this site"
  );
  if (!domainEngine) {
    check(
      domainPages.every((page) => !existsSync(join(PUB, page))) && !pages.en.includes('href="/domainre/"') && !pages.ko.includes('href="/ko/domainre/"'),
      "Vericull Domain: no engine bundle installed, so no /domainre/ page and no link to one"
    );
  } else {
    const engineDir = join(PUB, "domainre/engine");
    const engineManifest = JSON.parse(read("domainre/engine/manifest.json"));
    const walk = (dir, acc = []) => {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        if (statSync(full).isDirectory()) walk(full, acc); else if (name !== ".DS_Store") acc.push(full.slice(engineDir.length + 1));
      }
      return acc;
    };
    const present = walk(engineDir).filter((name) => name !== "manifest.json").sort();
    const listed = Object.keys(engineManifest.files || {}).sort();
    check(JSON.stringify(present) === JSON.stringify(listed) && listed.includes("engine-worker.mjs"), "Vericull Domain: the engine folder holds exactly the files its manifest lists");
    check(
      listed.every((name) => {
        const data = readFileSync(join(engineDir, name));
        return data.length === engineManifest.files[name].bytes && sha256(data) === engineManifest.files[name].sha256 && data.length <= 25 * 1024 * 1024;
      }),
      "Vericull Domain: every engine file has the size and SHA-256 its manifest lists and fits the asset limit"
    );
    check(Boolean(engineManifest.browser_path), "Vericull Domain: the manifest carries the measured browser-path figures");
    const errorCodes = ["not-macho", "invalid-elf", "no-arm64", "too-large", "no-code", "encrypted", "busy", "engine-failed"];
    for (const [lang, page] of [["en", domainPages[0]], ["ko", domainPages[1]]]) {
      const html = read(page);
      const strings = block(html, "vd-strings");
      check(
        ["vd-grades", "vd-record-note", "vd-unknowns", "vd-coverage", "vd-engine", "vd-files", "vd-scope", "vd-private", "vd-status", "vd-stop"].every((id) => html.includes(`id="${id}"`))
          && html.includes('<script type="module" src="/scripts/domain.js"></script>'),
        `${lang}: /domainre/ has the grades, unknowns, engine identity, scope and privacy statement the engine contract requires`
      );
      check(
        strings && errorCodes.every((code) => typeof strings.errors[code] === "string") && ["agreed", "single", "tentative", "contested"].every((tier) => strings.tiers[tier])
          && ["read", "flow", "grade"].every((stage) => strings.stages[stage]),
        `${lang}: /domainre/ has a message for every error code, grade and stage of the engine contract`
      );
      check(
        html.indexOf("never used in development") < html.indexOf("development set") || html.indexOf("개발에 쓰지 않은 프로그램") < html.indexOf("개발 자료에서의 기록"),
        `${lang}: /domainre/ lists the held-out record before the development record`
      );
      check(read(lang === "en" ? "index.html" : "ko/index.html").includes(`href="${lang === "en" ? "" : "/ko"}/domainre/"`), `${lang}: the nav links to Vericull Domain`);
    }
  }
}

// 2e. Menu panel, security-by-business page and the Vericull Domain explanatory pages.
{
  const local = (href) => href.startsWith("/") && !href.startsWith("//");
  const target = (href) => {
    const path = href.split("#")[0].split("?")[0];
    return join(PUB, path.endsWith("/") ? `${path}index.html` : path);
  };
  for (const pair of pagePairs) {
    for (const [lang, page] of [["en", pair.en], ["ko", pair.ko]]) {
      const html = read(page);
      const panel = (html.match(/<details class="site-menu" id="site-menu">[\s\S]*?<\/details>/) || [""])[0];
      const links = [...panel.matchAll(/<a ([^>]*)>/g)].filter((m) => !m[1].includes("hreflang")).map((m) => (m[1].match(/href="([^"]+)"/) || [])[1]).filter(Boolean);   // the language switch aside
      check(
        panel.includes("<summary") && html.includes('<script type="module" src="/scripts/menu.js"></script>') && links.length >= 12
          && links.filter(local).every((href) => existsSync(target(href))),
        `${page}: has the Menu panel and every page it lists exists`
      );
      check(
        links.filter(local).filter((href) => /^\/(ko\/)?[a-z]/.test(href) && !/^\/(audit|releases|verify)\//.test(href)).every((href) => (lang === "ko") === href.startsWith("/ko/")),
        `${page}: the Menu panel links to pages of its own language`
      );
    }
  }
  const menuScript = read("scripts/menu.js");
  check(!/innerHTML|fetch\(|eval\(/.test(menuScript) && menuScript.includes('"Escape"'), "menu.js: closes on Escape and requests nothing");
  check(
    !pages.en.includes("site-nav--glass") || (css.includes(".site-nav.site-nav--glass {") && /\.site-nav\.site-nav--glass \{[^}]*position: sticky/.test(css)
      && !css.split("/* Glass pill bar")[1].split("/* end glass pill bar */")[0].split("\n}\n").some((rule) => rule.includes("{") && !rule.includes("@") && !rule.split("{")[0].includes("site-nav--glass"))),
    "Glass pill bar: the bar is sticky, and every one of its rules is scoped to .site-nav--glass so it can be switched off"
  );
  check(
    menuScript.includes("part.inert = menu.open") && css.includes(".menu-open .menu-scrim") && css.includes("body:has(.site-menu[open]) .menu-scrim")
      && /\.menu-scrim \{[^}]*position: fixed[^}]*backdrop-filter: blur\(/.test(css) && pages.en.includes('<div class="menu-scrim" aria-hidden="true"></div>'),
    "Menu panel: a window-sized veil blurs and fades the page behind it, and the page is inert while the panel is open"
  );
  for (const [lang, page] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
    const html = read(page);
    const cards = [...html.matchAll(/<article class="case-card" id="case-([a-z-]+)">([\s\S]*?)<\/article>/g)];
    const states = cards.map((m) => (m[2].match(/case-state case-state-([a-z]+)/) || [])[1]);
    const count = (state) => states.filter((s) => s === state).length;
    const line = (html.match(/id="cases-count">([^<]*)</) || [])[1] || "";
    check(
      cards.length >= 9 && states.every((s) => ["published", "suite", "defined"].includes(s))
        && cards.every((m) => (m[2].match(/<dt>/g) || []).length === 4 && (m[2].match(/<li>/g) || []).length >= 3)
        && [cards.length, count("published"), count("suite"), count("defined")].every((n) => line.includes(String(n))),
      `${page}: every business has its promise, what must be provable, its cover and a state, and the counts in the lead match the cards`
    );
    const familyEvidence = JSON.parse(read("audit/phase20-family-gates-report.json")).deterministic_verification.family_gates;
    // Vericull's own published records, and the Vericull-developed asset records added in Stage 1.
    const expectedStates = new Map([["vericull", "published"], ["vericull-ntsb", "published"], ["galenos", "published"], ["sillok", "published"], ["simul", "published"]]);
    for (const [business, evidence] of Object.entries(familyEvidence)) {
      if (evidence.gate_status === "PASS" && evidence.py_js_canonical_match) expectedStates.set(business, "suite");
    }
    check(
      expectedStates.size === cards.length && new Set(cards.map((card) => card[1])).size === cards.length
        && cards.every((card, index) => expectedStates.get(card[1]) === states[index]),
      `${page}: published records and implemented family gates match the Phase 20 business list`
    );
  }
  for (const [lang, page] of [["en", "pqc/index.html"], ["ko", "ko/pqc/index.html"]]) {
    const html = read(page);
    const prefix = lang === "ko" ? "/ko" : "";
    const hasSpokes = [
      "https://github.com/RISCON-Labs/pq-verify",
      "https://github.com/RISCON-Labs/pqc-inventory",
      "https://github.com/RISCON-Labs/tls-pq-probe",
      "https://pq-firstaid.risconlabs.com",
    ].every((href) => html.includes(href));
    const hasNotice = html.includes("not an incident alert") || html.includes("사고 공지가 아닙니다");
    const hasNoPrivateLeak = ![
      "pq-incident-corpus",
      "pq-migration-harness",
      "hndl-triage",
      "psk-fallback",
      "archive-reseal",
      "seal-pq",
      "stateful-sig-auditor",
      "/Volumes/",
      "/Users/",
    ].some((tok) => html.includes(tok));
    check(
      hasSpokes && hasNotice && hasNoPrivateLeak && html.includes(`href="${prefix}/pqc/"`) && !/[\u2013\u2014]/.test(html),
      `${page}: lists all three public PQC spokes and PQ First-Aid, states preparedness disclaimer, links top nav PQC, and leaks zero private names/paths`
    );
  }
  if (domainEngine) {
    const zipped = readFileSync(join(PUB, "domainre/engine/engine.zip"));
    check(zipped.length > 0, "Vericull Domain: engine.zip is present for the measured-record page");
    for (const lang of ["en", "ko"]) {
      const prefix = lang === "ko" ? "ko/" : "";
      for (const doc of domainDocs) {
        const html = read(`${prefix}domainre/${doc}/index.html`);
        check(
          (html.match(/<nav class="dom-tabs"[\s\S]*?<\/nav>/) || [""])[0].split("<a ").length - 1 === 4 && html.includes('aria-current="page"'),
          `${prefix}domainre/${doc}/: has the four Vericull Domain tabs with the current one marked`
        );
      }
      const record = read(`${prefix}domainre/record/index.html`);
      const bp = JSON.parse(read("domainre/engine/manifest.json")).browser_path;
      check(
        ["agreed", "single", "tentative", "contested"].every((tier) => record.includes(`<code>${tier}</code>`))
          && record.includes(bp.analysis.functions.toLocaleString("en-US")) && record.includes(bp.decoder_text.real_programs.words_read_by_either_decoder.toLocaleString("en-US"))
          && (record.includes("measured with the command-line engine") || record.includes("명령줄 엔진으로 잰 것")),
        `${prefix}domainre/record/: prints the grade records, the bundle-against-command-line figures from the manifest, and says which engine was measured`
      );
      const limits = read(`${prefix}domainre/limits/index.html`);
      check(
        ["indirect-jump", "unresolved-jump", "possible-tail-jump", "runs-into", "opaque-bytes", "traps-outside-functions"].every((kind) => limits.includes(`<code>${kind}</code>`)),
        `${prefix}domainre/limits/: lists all six kinds of unknown the engine reports`
      );
    }
  }
}

// 2d. Korean pages draw Hangul from a subset font: every syllable a page uses has to be in the subset.
{
  const subset = new Set(readFileSync(join(SITE, "tools/fonts/subset-chars.txt"), "utf8"));
  for (const pair of pagePairs) {
    if (pair.slug === "security") continue;   // rendered by tools/render_security.py with its own text
    const missing = [...new Set(read(pair.ko).match(/[\uac00-\ud7a3]/g) || [])].filter((ch) => !subset.has(ch));
    check(missing.length === 0, `${pair.ko}: every Hangul syllable is in the Korean font subset${missing.length ? ` (missing ${missing.join("")}; run tools/subset_font.py)` : ""}`);
  }
}

// 3. Every dossier's VCVD 64-bit seal & router 5-fold OOF CV metrics match forensic-dossiers.json.
for (const rec of doc.dossiers) {
  for (const [lang, html] of Object.entries(pages)) {
    check(html.includes(rec.provenance_seal_hash), `${lang}: prints ${rec.short_id} VCVD seal ${rec.provenance_seal_hash}`);
  }
}
const cv = doc.router_model.cv_metrics_5fold_oof;
const aurocStr = cv.auroc.toFixed(4);
const f1Str = cv.f1.toFixed(4);
const brierStr = cv.brier_score.toFixed(4);
for (const [lang, html] of Object.entries(pages)) {
  check(
    html.includes(aurocStr) && html.includes(f1Str) && html.includes(brierStr),
    `${lang}: router 5-fold OOF metrics (AUROC=${aurocStr}, F1=${f1Str}, Brier=${brierStr}) match JSON`
  );
}

// 4. Standard Open-Source Packaging, Verbatim Licenses, 0 Labs Attribution & Zero Leaks Audit.
const rootMit = readFileSync(join(SITE, "LICENSE-MIT"), "utf8");
const rootApache = readFileSync(join(SITE, "LICENSE-APACHE"), "utf8");
const pubLicense = read("LICENSE.txt");
const rootNotices = readFileSync(join(SITE, "THIRD_PARTY_NOTICES.txt"), "utf8");
const pubNotices = read("THIRD_PARTY_NOTICES.txt");
const officialApacheSha256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30";
const oflPath = join(PUB, "fonts", "OFL.txt");
const fontLicense = existsSync(oflPath) ? read("fonts/OFL.txt") : "";
const oflSource = readFileSync(join(SITE, "tools", "fonts", "EB-Garamond-OFL.txt"), "utf8");
const oflText = oflSource.slice(oflSource.indexOf("SIL OPEN FONT LICENSE Version 1.1")).trimEnd();

check(
  rootMit.includes("Permission is hereby granted, free of charge") &&
    sha256(rootApache) === officialApacheSha256 &&
    pubLicense.includes(rootMit) &&
    pubLicense.includes(rootApache),
  "public/LICENSE.txt includes LICENSE-MIT and the byte-exact Apache-2.0 text"
);
check(
  rootNotices === pubNotices &&
    pubNotices.includes("Copyright (c) 2026 0 Labs") &&
    pubNotices.includes("https://github.com/0sec-labs/0") &&
    pubNotices.includes("Apache License, Version 2.0, Section 4(b)"),
  "THIRD_PARTY_NOTICES.txt matches the public copy and includes the 0 Labs notice and Apache-2.0 §4(b) attribution"
);
check(
  oflText.startsWith("SIL OPEN FONT LICENSE Version 1.1") &&
    fontLicense.includes(oflText) &&
    pubNotices.includes(fontLicense.trimEnd()) &&
    ["The Public Sans Project Authors", "The EB Garamond Project Authors", "The Red Hat Project Authors", "Kil Hyung-jin"]
      .every((author) => fontLicense.includes(author)),
  "Public font notices include the four copyright notices and the complete SIL Open Font License"
);
for (const reqFile of [
  "pyproject.toml",
  "README.md",
  "CONTRIBUTING.md",
  "Makefile",
  "package.json",
  "wrangler.example.json",
  ".gitignore",
  ".github/workflows/ci.yml",
  "public/404.html",
]) {
  check(existsSync(join(SITE, reqFile)), `Open-source repository file exists: ${reqFile}`);
}

const bannedPricingRe =
  /₩|\$390|\$1,490|49만|190만|490,000|1,900,000|\bVAT\b|부가세|견적|vc_eval_|pilot-requests/;

for (const pair of pagePairs) {
  for (const rel of [pair.en, pair.ko]) {
    const html = read(rel);
    check(!bannedPricingRe.test(html), `${rel}: zero commercial pricing tokens`);
    check(html.includes("MIT OR Apache-2.0"), `${rel}: states MIT OR Apache-2.0 open-source license`);
    check(html.includes("0 Labs") && html.includes("0sec-labs/0"), `${rel}: attributes 0 Labs (0sec-labs/0)`);
  }
}

function walkTextFiles(dir, acc = []) {
  for (const name of readdirSync(dir)) {
    if (
      name === "node_modules" ||
      name === ".wrangler" ||
      name === ".git" ||
      name === ".venv" ||
      name === "venv" ||
      name === "__pycache__" ||
      name === "build" ||
      name === "dist" ||
      name.endsWith(".egg-info")
    ) {
      continue;
    }
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walkTextFiles(p, acc);
    else if (
      [".js", ".mjs", ".py", ".h", ".cpp", ".c", ".html", ".md", ".txt", ".yml", ".json", ".jsonl", ".toml"].includes(
        extname(name)
      )
    ) {
      if (p !== join(SITE, "wrangler.json")) {
        acc.push(p);
      }
    }
  }
  return acc;
}

const repoTextFiles = walkTextFiles(SITE);

// Hash-sealed token audit (scans ALL files including check_site.mjs itself without storing banned tokens in plain text)
const BANNED_COPY_HASHES = new Set([
  "04a4376524717b34",
  "f1481054564dff25",
  "d8df003126e7fffd",
  "66ae0a4b72f245f3",
  "9947946bb0a57970",
]);
const BANNED_CONF_HASHES = new Set([
  "017b22e0dcaedc37",
  "87ada2a11715e6dc",
  "a2ce467800e31830",
  "56f2982c25cc30b5",
  "35081d93c84d1ca6",
  "290790bec07560fe",
]);

function scanTokenHashes(text, hashSet) {
  const low = text.toLowerCase();
  const tokens = low.match(/[a-z0-9_,.-]{3,36}/g) || [];
  for (let i = 0; i < tokens.length; i++) {
    const h1 = sha256(tokens[i]).slice(0, 16);
    if (hashSet.has(h1)) return true;
    if (i + 1 < tokens.length) {
      const h2 = sha256(tokens[i] + " " + tokens[i + 1]).slice(0, 16);
      if (hashSet.has(h2)) return true;
    }
  }
  return false;
}

const copyHits = [];
const confHits = [];
const depHits = [];
const selfPath = fileURLToPath(import.meta.url);

const CVE_V2_FILES = new Set(["corpus/real-oss-cve-v2.json", "tools/build_real_oss_cve_v2.py"]);
const NF_TABLES_SUBSYS_HASH = sha256("nf_tables").slice(0, 16);
const BANNED_COPY_HASHES_CVE_V2 = new Set([...BANNED_COPY_HASHES].filter((h) => h !== NF_TABLES_SUBSYS_HASH));

for (const p of repoTextFiles) {
  const s = readFileSync(p, "utf8");
  const relP = p.slice(SITE.length + 1);
  if (p !== selfPath && (s.includes("0sec" + "_rea") || s.includes("from crypto" + "graphy") || s.includes("import crypto" + "graphy"))) {
    depHits.push(relP);
  }
  const activeCopyHashes = CVE_V2_FILES.has(relP) ? BANNED_COPY_HASHES_CVE_V2 : BANNED_COPY_HASHES;
  if (
    scanTokenHashes(s, activeCopyHashes) ||
    /\b55\s*\+\s*9\b|flag\{|ctf\{|50\s*→\s*1/.test(s)
  ) {
    if (p !== selfPath) copyHits.push(relP);
  }
  if (scanTokenHashes(s, BANNED_CONF_HASHES)) {
    confHits.push(relP);
  }
}

check(
  depHits.length === 0,
  `zero external repo or pip cryptography dependencies across ${repoTextFiles.length} files${depHits.length ? ": " + depHits.join(", ") : ""}`
);
check(
  copyHits.length === 0,
  `configured upstream fingerprints absent across ${repoTextFiles.length} files${copyHits.length ? ": " + copyHits.join(", ") : ""}`
);
check(
  confHits.length === 0,
  `configured private corpus/RTL fingerprints absent across ${repoTextFiles.length} files${confHits.length ? ": " + confHits.join(", ") : ""}`
);

// 5. Strict Refero warm-paper design-system & CSP checks across ALL 12 pages.
check(!/#fff(?:fff)?\b/i.test(css) && !/#000(?:000)?\b/i.test(css), "CSS contains zero pure #ffffff or #000000 hex values");
check(!/linear-gradient|radial-gradient/i.test(css), "CSS contains zero gradients (flat warm paper aesthetic)");
{
  // Pill shapes are kept few: the glass pill bar and its controls, nothing else.
  const [beforeGlass, rest = ""] = css.split("/* Glass pill bar");
  const afterGlass = rest.split("/* end glass pill bar */")[1] || "";
  check(!/9999?px/.test((beforeGlass + afterGlass).replace(/-9999px/g, "")), "CSS keeps 999px pill radii to the glass pill bar block");
}
check(
  css.includes("#f7f7f4") &&
    css.includes("#f2f1ed") &&
    css.includes("#e6e5e0") &&
    css.includes("#26251e") &&
    css.includes("#f54e00"),
  "CSS defines Parchment, Bone, Linen, Ink, and Ember tokens"
);
check(
  headers.includes("script-src 'self'") &&
    headers.includes("style-src 'self'") &&
    headers.includes("font-src 'self'"),
  "_headers enforces strict self-only CSP"
);
{
  // Strict response headers on every page, and on every Worker (API) response.
  const siteBlock = headers.split(/\n\s*\n/)[0];
  check(
    siteBlock.startsWith("/*") &&
      /^\s+Content-Security-Policy: .*frame-ancestors 'none'/m.test(siteBlock) &&
      /^\s+X-Content-Type-Options: nosniff$/m.test(siteBlock) &&
      /^\s+X-Frame-Options: DENY$/m.test(siteBlock) &&
      /^\s+Referrer-Policy: strict-origin-when-cross-origin$/m.test(siteBlock),
    "_headers: every page gets CSP, X-Content-Type-Options nosniff, X-Frame-Options DENY and Referrer-Policy strict-origin-when-cross-origin"
  );
  const workerSrc = readFileSync(join(SITE, "src/worker.js"), "utf8");
  check(
    /"x-content-type-options": "nosniff"/.test(workerSrc) &&
      /"x-frame-options": "DENY"/.test(workerSrc) &&
      /"referrer-policy": "strict-origin-when-cross-origin"/.test(workerSrc) &&
      /"content-security-policy": "default-src 'none'; frame-ancestors 'none'/.test(workerSrc),
    "Worker: every API response carries nosniff, X-Frame-Options DENY, Referrer-Policy and a deny-all CSP"
  );
  // R3-10: a release promotion that did not finish leaves its journal; such a tree is never deployed.
  check(
    !existsSync(join(SITE, "build/release-stage/PROMOTION-IN-PROGRESS.json")),
    "release promotion is complete (no PROMOTION-IN-PROGRESS journal)"
  );
}

const ids = (html) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));

for (const pair of pagePairs) {
  const enHtml = read(pair.en);
  const koHtml = read(pair.ko);

  for (const [label, html] of [
    [pair.en, enHtml],
    [pair.ko, koHtml],
  ]) {
    const prefix = label.startsWith("ko/") ? "/ko" : "";
    const header = html.match(/<header\b[\s\S]*?<\/header>/)?.[0] || "";
    const footer = html.match(/<footer\b[\s\S]*?<\/footer>/)?.[0] || "";
    check(
      ["ntsb", "security"].every((slug) => [header, footer].every((section) => section.includes(`href="${prefix}/${slug}/"`))),
      `${label}: same-language security and NTSB links in header and footer`
    );
    check(!/\sstyle="/i.test(html), `${label}: zero inline style="..." attributes`);
    const preloads = [...html.matchAll(/<link[^>]+rel="preload"[^>]+href="([^"]+)"/g)].map((m) => m[1]);
    check(
      preloads.length > 0 && preloads.every((p) => existsSync(join(PUB, p))),
      `${label}: all ${preloads.length} preloaded font files exist`
    );
    const links = html.match(/<a\s[^>]*href="https?:\/\/[^"]*"[^>]*>/g) || [];
    check(
      links.every((a) => a.includes('target="_blank"') && a.includes("noopener")),
      `${label}: all ${links.length} external links have target="_blank" rel="noopener"`
    );
  }

  const [enIds, koIds] = [ids(enHtml), ids(koHtml)];
  const diff = [...enIds].filter((i) => !koIds.has(i)).concat([...koIds].filter((i) => !enIds.has(i)));
  check(
    diff.length === 0,
    `${pair.slug}: EN and KO pages have identical element IDs (${enIds.size})${diff.length ? ": " + diff.join(", ") : ""}`
  );
}

for (const [language, prefix] of [["en", ""], ["ko", "ko/"]]) {
  const shell = read(`${prefix}ntsb/index.html`);
  const script = shell.match(/\bsrc="(\/ntsb\/assets\/[^"/]+\.js)"/)?.[1];
  const style = shell.match(/\bhref="(\/ntsb\/assets\/[^"/]+\.css)"/)?.[1];
  check(
    shell.includes(`<html lang="${language}">`) && shell.includes(`rel="canonical" href="https://vericull.risconlabs.com/${prefix}ntsb/"`)
      && [script, style].every((asset) => asset && existsSync(join(PUB, asset))),
    `${language}: Vericull NTSB canonical shell and its shared static assets exist`
  );
}

const securityVersion = JSON.parse(readFileSync(join(SITE, "tools/security-package/package.json"), "utf8")).version;
const securityRelease = `vericull-security-v${securityVersion}`;
const securityArchiveName = `${securityRelease}.tar.gz`;
const securityArchive = `downloads/${securityArchiveName}`;
const securityChecksum = `downloads/${securityRelease}.sha256`;
check(
  existsSync(join(PUB, securityArchive)) && existsSync(join(PUB, securityChecksum))
    && read(securityChecksum) === `${sha256(readFileSync(join(PUB, securityArchive)))}  ${securityArchiveName}\n`,
  "The portable security package matches its published SHA-256"
);
for (const prefix of ["", "ko/"]) {
  const securityPage = read(`${prefix}security/index.html`);
  check(
    securityPage.includes(`href="/${securityArchive}" download`) && securityPage.includes(`href="/${securityChecksum}"`),
    `${prefix ? "KO" : "EN"} security page links to package v${securityVersion} and its SHA-256`
  );
}

// 5b. Crawler-facing files, structured data and the static NTSB body (written by tools/render_pages.py
//     and tools/build_ntsb.py). No page may carry an executable inline script; JSON data blocks are allowed.
{
  const ORIGIN = "https://vericull.risconlabs.com";
  const LONG_DASH = /[\u2013\u2014]/;
  const htmlFiles = [];
  const walkHtml = (dir) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walkHtml(full);
      else if (name.endsWith(".html")) htmlFiles.push(full.slice(PUB.length + 1));
    }
  };
  walkHtml(PUB);
  const routeOf = (rel) => "/" + rel.slice(0, -"index.html".length);
  const indexPages = htmlFiles.filter((rel) => rel === "index.html" || rel.endsWith("/index.html")).sort();

  // Scripts: an element either loads a same-origin file and has no body, or is a JSON data block
  // (application/json, application/ld+json) and has no src. Anything else would be an inline script.
  // The tags and their attribute names come from the tokenizer in scanHtmlTags, not from a pattern match,
  // and each src is resolved against the address the page is served at.
  const inlineScripts = [];
  const handlers = [];
  let scriptElements = 0;
  for (const rel of htmlFiles) {
    const html = read(rel);
    const served = `${ORIGIN}/${rel.endsWith("index.html") ? rel.slice(0, -"index.html".length) : rel}`;
    const gate = scriptGateProblems(html, served, ORIGIN);
    scriptElements += gate.scriptCount;
    for (const problem of gate.scripts) inlineScripts.push(`${rel}: ${problem}`);
    if (gate.handlers.length) handlers.push(`${rel}: ${gate.handlers.join(" ")}`);
  }
  check(
    inlineScripts.length === 0 && scriptElements > 0,
    `no executable inline <script> among the ${scriptElements} script elements the HTML tokenizer finds in ${htmlFiles.length} HTML files; only same-origin src scripts and JSON data blocks${inlineScripts.length ? ": " + inlineScripts.join(", ") : ""}`
  );
  check(handlers.length === 0, `no inline event-handler attributes in ${htmlFiles.length} HTML files${handlers.length ? ": " + handlers.join(", ") : ""}`);
  check(
    !/script-src[^;]*'unsafe-inline'/.test(headers) && !/script-src[^;]*'unsafe-eval'/.test(headers),
    "_headers: no script-src allows 'unsafe-inline' or 'unsafe-eval'"
  );

  // JSON-LD and the favicon links on every indexable page; the favicon link on 404.html too.
  const ldProblems = [];
  for (const rel of indexPages) {
    const html = read(rel);
    const url = ORIGIN + routeOf(rel);
    const blocks = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => m[1]);
    const head = html.split("</head>")[0];
    let data = null;
    try {
      data = blocks.length === 1 ? JSON.parse(blocks[0]) : null;
    } catch {
      data = null;
    }
    const home = rel === "index.html" || rel === "ko/index.html";
    const lang = rel.startsWith("ko/") ? "ko" : "en";
    const nodes = data && Array.isArray(data["@graph"]) ? data["@graph"] : [];
    const software = nodes.find((node) => node["@type"] === "SoftwareApplication");
    const expectedVer = hasV5Manifest ? v5Manifest.version : manifest.version;
    const expectedSdkUrl = ORIGIN + (hasV5Manifest ? "/releases/vericull-oss-sdk-v5.tar.gz" : manifest.artifacts["vericull-oss-sdk-v4.tar.gz"].path);
    const shapeOk = data && data["@context"] === "https://schema.org" && (home
      ? nodes.some((node) => node["@type"] === "WebSite" && node.url === `${ORIGIN}/`) && software && software.url === url
        && software.softwareVersion === expectedVer && software.inLanguage === lang
        // operatingSystem names operating systems only; runtimes are softwareRequirements; downloadUrl is a release archive.
        && software.operatingSystem === "Linux, macOS, Windows" && !/python|browser/i.test(software.operatingSystem)
        && typeof software.softwareRequirements === "string" && /Python 3\.9/.test(software.softwareRequirements) && /browser/i.test(software.softwareRequirements)
        && software.downloadUrl === expectedSdkUrl
        && /^\/releases\/[^/]+\.tar\.gz$/.test(software.downloadUrl.slice(ORIGIN.length))
        && existsSync(join(PUB, software.downloadUrl.slice(ORIGIN.length + 1)))
      : data["@type"] === "WebPage" && data.url === url && data["@id"] === url && data.inLanguage === lang
        && typeof data.name === "string" && data.name.length > 0 && typeof data.description === "string" && data.description.length > 0
        && data.isPartOf && data.isPartOf["@id"] === `${ORIGIN}/#website`);
    if (
      !shapeOk || /[<>&]/.test(blocks[0]) || LONG_DASH.test(blocks[0]) || !head.includes(blocks[0])
      || !/<link rel="icon" href="\/favicon\.ico" sizes="32x32"\s*\/?>/.test(head) || !/<link rel="icon"[^>]*type="image\/svg\+xml"/.test(head)
      || !html.includes(`<link rel="canonical" href="${url}"`)
    ) ldProblems.push(rel);
  }
  check(
    ldProblems.length === 0,
    `all ${indexPages.length} indexable pages carry one parseable Schema.org JSON-LD block in <head> (WebSite + SoftwareApplication on the home pages with operating systems, softwareRequirements and a downloadUrl that is the SDK archive in manifest.json, WebPage elsewhere), escaped and free of long dashes, with the favicon.ico and SVG icon links${ldProblems.length ? ": " + ldProblems.join(", ") : ""}`
  );
  check(/<link rel="icon" href="\/favicon\.ico" sizes="32x32">/.test(read("404.html")), "404.html links favicon.ico");

  // sitemap.xml lists exactly the built index pages, each by its canonical address.
  const sitemap = read("sitemap.xml");
  const locs = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  const expectedLocs = indexPages.map((rel) => ORIGIN + routeOf(rel));
  const alternates = [...sitemap.matchAll(/<xhtml:link rel="alternate" hreflang="[^"]+" href="([^"]+)"\/>/g)].map((m) => m[1]);
  check(
    sitemap.startsWith('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"')
      && locs.length === new Set(locs).size && JSON.stringify([...locs].sort()) === JSON.stringify([...expectedLocs].sort())
      && locs.every((loc) => loc.endsWith("/") && existsSync(join(PUB, loc.slice(ORIGIN.length + 1), "index.html")))
      && alternates.every((href) => locs.includes(href)) && !sitemap.includes("404") && !LONG_DASH.test(sitemap),
    `sitemap.xml lists exactly the ${indexPages.length} built pages by canonical address, every <loc> and alternate is a file on disk, and 404.html is absent`
  );
  check(
    read("robots.txt") === `User-agent: *\nAllow: /\nSitemap: ${ORIGIN}/sitemap.xml\n`,
    "robots.txt allows every path and names the sitemap"
  );

  // favicon.ico: a one-image ICO that embeds a 32x32 RGBA PNG drawn from favicon.svg.
  {
    const ico = readFileSync(join(PUB, "favicon.ico"));
    const png = ico.subarray(22);
    const svg = read("favicon.svg");
    let pixels = null;
    try {
      const idat = [];
      for (let at = 8; at < png.length; ) {
        const size = png.readUInt32BE(at);
        if (png.toString("latin1", at + 4, at + 8) === "IDAT") idat.push(png.subarray(at + 8, at + 8 + size));
        at += 12 + size;
      }
      const raw = inflateSync(Buffer.concat(idat));
      pixels = (x, y) => [...raw.subarray(y * (1 + 32 * 4) + 1 + x * 4, y * (1 + 32 * 4) + 5 + x * 4)];
      if (raw.length !== 32 * (1 + 32 * 4) || [...Array(32).keys()].some((y) => raw[y * (1 + 32 * 4)] !== 0)) pixels = null;
    } catch {
      pixels = null;
    }
    const hex = (rgba) => "#" + rgba.slice(0, 3).map((v) => v.toString(16).padStart(2, "0")).join("");
    check(
      ico.length > 22 + 8 && ico.subarray(0, 6).toString("hex") === "000001000100"
        && ico[6] === 32 && ico[7] === 32 && ico.readUInt16LE(10) === 1 && ico.readUInt16LE(12) === 32
        && ico.readUInt32LE(14) === ico.length - 22 && ico.readUInt32LE(18) === 22
        && png.subarray(0, 8).toString("hex") === "89504e470d0a1a0a" && png.toString("latin1", 12, 16) === "IHDR"
        && png.readUInt32BE(16) === 32 && png.readUInt32BE(20) === 32 && png[24] === 8 && png[25] === 6,
      "favicon.ico has the ICO magic bytes, one 32x32 32-bit entry and an embedded 8-bit RGBA PNG of 32x32"
    );
    check(
      pixels !== null && ["#26251e", "#f7f7f4", "#f54e00"].every((colour) => svg.includes(colour))
        && pixels(0, 0)[3] === 0 && pixels(31, 31)[3] === 0
        && hex(pixels(4, 16)) === "#26251e" && pixels(4, 16)[3] === 255
        && hex(pixels(16, 22)) === "#f7f7f4" && hex(pixels(23, 22)) === "#f54e00",
      "favicon.ico draws favicon.svg: transparent rounded corners, the ink tile, the paper V and the ember square"
    );
  }

  // security.txt (RFC 9116) at both addresses, and llms.txt.
  {
    const expires = hasV5Manifest ? "2027-11-25T00:00:00Z" : "2027-11-23T00:00:00Z";
    const expected = hasV5Manifest
      ? `Contact: mailto:security@risconlabs.com\nContact: mailto:hello@risconlabs.com\nExpires: ${expires}\nPreferred-Languages: en, ko\nCanonical: ${ORIGIN}/.well-known/security.txt\nCanonical: ${ORIGIN}/security.txt\nPolicy: ${ORIGIN}/security/disclosure/\n`
      : `Contact: mailto:hello@risconlabs.com\nExpires: ${expires}\nPreferred-Languages: en, ko\nCanonical: ${ORIGIN}/.well-known/security.txt\nCanonical: ${ORIGIN}/security.txt\n`;
    const securityTxt = read(".well-known/security.txt");
    const canonicals = securityTxt.split("\n").filter((line) => line.startsWith("Canonical: ")).map((line) => line.slice("Canonical: ".length));
    check(
      securityTxt === expected && read("security.txt") === expected,
      "/.well-known/security.txt and /security.txt carry the same RFC 9116 fields"
    );
    check(
      canonicals.length === 2 && canonicals[0] === `${ORIGIN}/.well-known/security.txt` && canonicals[1] === `${ORIGIN}/security.txt`
        && canonicals.every((uri) => existsSync(join(PUB, uri.slice(ORIGIN.length + 1)))),
      "security.txt lists both served addresses as separate Canonical lines (RFC 9116 2.5.2)"
    );
    if (hasV5Manifest) {
      check(
        /^Policy:\s+https:\/\/vericull\.risconlabs\.com\/security\/disclosure\/$/m.test(securityTxt) && existsSync(join(PUB, "security/disclosure/index.html")),
        "security.txt Policy field resolves to the vulnerability disclosure policy page /security/disclosure/ (RFC 9116 2.5.7)"
      );
    } else {
      check(!/^Policy:/im.test(securityTxt), "security.txt has no Policy field, since there is no vulnerability disclosure policy page (RFC 9116 2.5.7)");
    }
    check(Date.parse(expires) > Date.now(), `security.txt has not expired (Expires: ${expires})`);
    const llms = read("llms.txt");
    const llmsLinks = [...llms.matchAll(/\]\((https?:\/\/[^)\s]+)\)/g)].map((m) => m[1]);
    const missing = llmsLinks.filter((href) => {
      if (!href.startsWith(`${ORIGIN}/`)) return true;
      const path = href.slice(ORIGIN.length + 1);
      return !existsSync(join(PUB, path.endsWith("/") || path === "" ? join(path, "index.html") : path));
    });
    const metrics = manifest.gbdt_cv_metrics;
    check(
      llms.startsWith("# Vericull\n\n> ") && llmsLinks.length >= 12 && missing.length === 0 && !LONG_DASH.test(llms)
        && llms.includes(manifest.license) && llms.toLowerCase().includes(`version ${hasV5Manifest ? v5Manifest.version : manifest.version}`) && llms.includes("Ed25519")
        && llms.includes(`AUROC ${metrics.auroc.toFixed(4)}`) && llms.includes(`F1 ${metrics.f1.toFixed(4)}`)
        && llms.includes("They are not field accuracy") && llms.includes("synthetic records")
        && ["456 of 480", "24 of 48"].every((text) => llms.includes(text) && pages.en.includes(text))
        && llms.includes(`${ORIGIN}/ko/`) && llms.includes(`${ORIGIN}/ntsb/`)
        // M1: the rule and the model score the same, on different records; the label is not a classifier input.
        && !llms.includes("the same 456 of") && llms.includes("they are not the same 456")
        && llms.includes("both correct on 444 records and differ on 24")
        && !llms.includes("not encoded in the submitted fields") && llms.includes("not passed to the classifier as an input feature")
        && llms.includes("`case_id`") && llms.includes("`scenario_kind`")
        // M2: publisher-signed, user-signed and unsigned receipts are told apart.
        && !llms.includes("Ed25519-signed receipt that can be verified offline") && !llms.includes("against the published public key")
        && ["(a) Publisher-signed", "(b) User-signed", "(c) Unsigned", "fails against the publisher key", "no signature"].every((text) => llms.includes(text))
        && (llms.match(/`--key-file`/g) || []).length >= 5,
      `llms.txt is Markdown with ${llmsLinks.length} links that all resolve to built files, states the benchmark scores with the synthetic-fixture caveat as the home page does, says the rule and the model each score 456 of 480 on different records, and tells publisher-signed, user-signed and unsigned receipts apart${missing.length ? ": missing " + missing.join(", ") : ""}`
    );
    const rule = (path) => (headers.split(/\n(?=\S)/).find((block) => block.startsWith(`${path}\n`)) || "");
    const typed = { "/robots.txt": "text/plain; charset=utf-8", "/sitemap.xml": "application/xml; charset=utf-8", "/llms.txt": "text/plain; charset=utf-8",
      "/security.txt": "text/plain; charset=utf-8", "/.well-known/security.txt": "text/plain; charset=utf-8", "/favicon.ico": "image/x-icon" };
    check(
      Object.entries(typed).every(([path, type]) => rule(path).includes(`\n  Content-Type: ${type}\n`) && !rule(path).includes("!"))
        && Object.keys(typed).every((path) => existsSync(join(PUB, path.slice(1)))),
      "_headers names a Content-Type for robots.txt, sitemap.xml, llms.txt, both security.txt addresses and favicon.ico, and removes no site-wide security header from them"
    );
  }

  // The NTSB pages: a static reading copy inside #root, generated from cases.json, which React replaces on mount.
  {
    const escapeHtml = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;");
    const record = JSON.parse(read("ntsb/cases.json"));
    const bundle = readFileSync(join(PUB, record.bundle.slice(1)));
    const bundleText = bundle.toString("utf8");
    const bundleIds = [...new Set([...bundleText.matchAll(/AIID #(\d+)/g)].map((m) => Number(m[1])))].sort((a, b) => a - b);
    check(
      record.schema === "vericull.ntsb-cases.v1" && record.count === record.cases.length && record.count > 0
        && record.bundle_sha256 === sha256(bundle) && read("ntsb/index.html").includes(`src="${record.bundle}"`)
        && JSON.stringify(record.cases.map((c) => c.aiid).sort((a, b) => a - b)) === JSON.stringify(bundleIds)
        && record.cases.every((c) => c.id === `AIID #${c.aiid}` && /^\d{4}-\d{2}-\d{2}$/.test(c.incident_date)
          && c.record_url === `https://incidentdatabase.ai/cite/${c.aiid}/` && c.title.en && c.title.ko)
        && !LONG_DASH.test(JSON.stringify(record)),
      `ntsb/cases.json lists the ${record.count} AIID scenarios of the bundle the page loads (same SHA-256), with a title in both languages`
    );
    check(
      /createRoot\(document\.getElementById\("root"\)\)\.render\(/.test(bundleText) && !/hydrateRoot\(document/.test(bundleText),
      "NTSB bundle mounts with createRoot(#root).render, which replaces the static copy instead of hydrating it"
    );
    for (const [lang, prefix] of [["en", ""], ["ko", "ko/"]]) {
      const html = read(`${prefix}ntsb/index.html`);
      const body = (html.match(/<body>([\s\S]*)<\/body>/) || ["", ""])[1].trim();
      const root = (body.match(/^<div id="root">([\s\S]*)<\/div>$/) || [null, null])[1];
      const text = (root || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
      const rows = [...(root || "").matchAll(/<tr><td>[\s\S]*?<\/tr>/g)].map((m) => m[0]);
      check(
        root !== null && (html.match(/id="root"/g) || []).length === 1 && (root.match(/<main\b/g) || []).length === 1
          && (root.match(/<h1\b/g) || []).length === 1 && (root.match(/<h2\b/g) || []).length >= 4
          && text.length > 1500 && !/<script\b|<style\b|\sstyle=|\son[a-z]+\s*=/i.test(root) && !LONG_DASH.test(root)
          && html.includes('<link rel="stylesheet" href="/ntsb/static.css" />') && existsSync(join(PUB, "ntsb/static.css")),
        `${lang}: /ntsb/ carries ${text.length} characters of static text inside #root (one main, one h1, sections), with no script, style attribute or long dash, and nothing else in <body>`
      );
      check(
        rows.length === record.count && record.cases.every((c, i) => rows[i].includes(`href="${c.record_url}"`) && rows[i].includes(`>${escapeHtml(c.id)}</a>`)
          && rows[i].includes(`<td>${c.incident_date}</td>`) && rows[i].includes(`<td>${escapeHtml(c.title[lang])}</td>`)),
        `${lang}: the static case table has the ${record.count} rows of ntsb/cases.json in the same order`
      );
    }
    const staticCss = read("ntsb/static.css");
    check(
      !LONG_DASH.test(staticCss) && [...staticCss.matchAll(/(^|\})\s*([^{}@/][^{}]*)\{/g)].every((m) => m[2].trim().split(",").every((sel) => sel.trim().startsWith(".ntsb-static")))
        && [...staticCss.matchAll(/font-size:\s*(\d+)px/g)].every((m) => Number(m[1]) >= 12) && !/url\(|@import/.test(staticCss),
      "ntsb/static.css styles only the static copy (.ntsb-static), with no font below 12px and no external reference"
    );
  }
}

// 6. Run Node unit, native smoke, Worker, Suite & CLI tests: the files of `npm test`, with the
// runner's own passed/failed/skipped/cancelled counts (P3-N11).
const testPaths = liveTestPaths();
const PLATFORM_SKIPS = {
  win32: [
    "rejects nonregular evidence and key files without waiting for a pipe writer",
    "CLI rejects special files promptly and still reviews a regular file",
  ],
};
const OPTIONAL_DOMAIN_ENGINE_SKIPS = [
  "V3-9 engine worker keeps integers beyond 2^53 as exact decimal strings",
  "V3-9 engine worker uses the exact parser and its manifest lists the patched bytes",
  "R2 P3-N5 confinedEnginePath keeps runtime paths inside the same-origin engine folder",
  "R2 P3-N5 engine worker refuses a swapped capstone.js before executing it",
  "R2 P3-N5 engine worker refuses an unlisted pyodide.mjs digest and a path outside its folder",
  "R2 P3-N6 Domain page: Stop during engine start releases the analysis; a stuck start times out",
];
{
  let tap = "";
  let runnerError = null;
  try {
    // A NODE_TEST_CONTEXT inherited from an outer runner would redirect the report away from stdout.
    const { NODE_TEST_CONTEXT, ...testEnv } = process.env;
    tap = execFileSync(process.execPath, ["--test", "--test-concurrency=1", "--test-reporter=tap", ...testPaths], {
      cwd: SITE,
      env: { ...testEnv, VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS: "1" },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch (e) {
    runnerError = e;
    tap = String(e.stdout || "");
  }
  const summary = parseNodeTestTap(tap);
  const counts = `${summary.pass} passed, ${summary.fail} failed, ${summary.skipped} skipped, ${summary.cancelled} cancelled, ${summary.todo} todo of ${summary.tests}`;
  const effectiveSkips = domainEngine
    ? PLATFORM_SKIPS
    : { ...PLATFORM_SKIPS, [process.platform]: [...(PLATFORM_SKIPS[process.platform] || []), ...OPTIONAL_DOMAIN_ENGINE_SKIPS] };
  const runProblems = testPaths.length ? testRunProblems(summary, process.platform, effectiveSkips) : ["package.json test script is missing the expected test group"];
  if (runnerError && !runProblems.length) runProblems.push(`the test runner exited with status ${runnerError.status}`);
  if (runProblems.length === 0) {
    ok.push(`Node test runner (${testPaths.length} files): ${counts}`);
  } else {
    const failing = tap.split(/\r?\n/).filter((line) => /^\s*not ok \d+/.test(line)).slice(0, 20).join("\n");
    problems.push(`Node tests (${counts}): ${runProblems.join("; ")}${failing ? `\n${failing}` : ""}`);
  }
}

// The v4 suite enforces a stricter TAP contract, including the exact skip reason.
try {
  execFileSync("make", ["clean-test-output"], { cwd: SITE, stdio: "pipe" });
  const ncOut = execFileSync("python3", ["-I", "-B", "tools/v4_baseline_archive.py", "--", "python3", "-I", "-B", "tools/check_nc_tap.py", "--expect-state", "auto"], { cwd: SITE, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  ok.push(ncOut.trim().split("\n").at(-1));
} catch (err) {
  problems.push(`Historical negative controls failed: ${String(err.stderr || err.message).trim()}`);
}

// 7. Isolated stdlib Python (`python3 -I`) standalone RFC 8032 Ed25519 verifiers + 5 Suite presets.
if (process.argv.includes("--python")) {
  try {
    execFileSync("python3", ["-I", "-B", "tools/v4_baseline_archive.py", "--", "python3", "-I", "-B", "tools/h00_audit.py", "--verify"], { cwd: SITE, stdio: "pipe" });
    ok.push("H-00 unified 7-pillar audit pipeline (tools/h00_audit.py --verify) matches public/audit/h00-audit-report.json and signed assurance-manifest.json");
  } catch (e) {
    problems.push(`H-00 audit pipeline verification failed:\n${String(e.stderr || e.stdout || e.message).trim()}`);
  }
  try {
    const smOut = execFileSync("python3", ["-I", "-B", "tools/v4_baseline_archive.py", "--", "python3", "-I", "-B", "tools/sign_assurance_manifest.py", "--verify"], { cwd: SITE, encoding: "utf8", stdio: "pipe" });
    const smDoc = JSON.parse(smOut.trimEnd().split("\n").at(-1));
    if (smDoc.verify !== "ok" || smDoc.artifacts_bound !== 37) throw new Error("Unexpected v4 signed-manifest verification result");
    ok.push(`Publisher Ed25519 assurance manifest (tools/sign_assurance_manifest.py --verify) verifies all ${smDoc.artifacts_bound} bound artifacts offline`);
  } catch (e) {
    problems.push(`Assurance manifest signature verification failed:\n${String(e.stderr || e.stdout || e.message).trim()}`);
  }
  try {
    execFileSync("python3", ["-I", "-B", "tools/v4_baseline_archive.py", "--", "python3", "-I", "-B", "tools/build_witness_kit.py", "--verify"], { cwd: SITE, stdio: "pipe" });
    ok.push("Deterministic Phase 4 witness kit (tools/build_witness_kit.py --verify) reproduces public/releases/vericull-witness-kit-v4.tar.gz byte-for-byte");
  } catch (e) {
    problems.push(`Witness kit deterministic verification failed:\n${String(e.stderr || e.stdout || e.message).trim()}`);
  }
  try {
    execFileSync("python3", ["-I", "-B", "tools/v4_baseline_archive.py", "--", "python3", "-I", "-B", "tools/build_open_refutation_kit.py", "--verify"], { cwd: SITE, stdio: "pipe" });
    ok.push("Deterministic Phase 7 air-gapped Open Refutation Kit (tools/build_open_refutation_kit.py --verify) reproduces slugged archive byte-for-byte");
  } catch (e) {
    problems.push(`Open Refutation Kit deterministic verification failed:\n${String(e.stderr || e.stdout || e.message).trim()}`);
  }
  try {
    execFileSync("python3", ["-B", "tools/build_security_package.py", "--check"], { cwd: SITE, stdio: "pipe" });
    ok.push("Portable security package matches its checked source inputs and internal manifest");
  } catch (e) {
    problems.push(`Portable security package check failed:\n${String(e.stderr || e.stdout || e.message).trim()}`);
  }
  try {
    execFileSync("python3", ["-B", "tools/test_build_security_package.py"], { cwd: SITE, stdio: "pipe" });
    ok.push("Portable security package release regression tests pass");
  } catch (e) {
    problems.push(`Portable security package release tests failed:\n${String(e.stderr || e.stdout || e.message).trim()}`);
  }
  try {
    const pqcContractOut = execFileSync("python3", ["-I", "-B", "tools/vericull_pqc_gate.py", "check-contract"], { cwd: SITE, encoding: "utf8", stdio: "pipe" });
    const pqcContractDoc = JSON.parse(pqcContractOut);
    if (pqcContractDoc.verdict !== "PASS") throw new Error(`Unexpected PQC contract verdict: ${pqcContractDoc.verdict}`);
    execFileSync("python3", ["-I", "-B", "tests/test_pqc_gate.py"], { cwd: SITE, stdio: "pipe" });
    ok.push("Vericull PQC Hub-and-Spoke contract and fail-closed gate tests (tools/vericull_pqc_gate.py + tests/test_pqc_gate.py) pass");
  } catch (e) {
    problems.push(`Vericull PQC gate check failed:\n${String(e.stderr || e.stdout || e.message).trim()}`);
  }
  try {
    execFileSync(
      "python3",
      [
        "-I",
        "public/verify/vericull_verify.py",
        "public/data/forensic-dossiers.json",
        "--key",
        doc.signing.public_key_hex,
        "--bundle-hash",
        doc.bundle_sha256,
      ],
      { cwd: SITE, stdio: "pipe" }
    );
    execFileSync(
      "python3",
      [
        "-I",
        "public/releases/vericull_cli.py",
        "verify",
        "public/data/forensic-dossiers.json",
        "--key",
        doc.signing.public_key_hex,
        "--bundle-hash",
        doc.bundle_sha256,
      ],
      { cwd: SITE, stdio: "pipe" }
    );
    for (const [svc, preset] of [
      ["audit", "default"],
      ["arena", "default"],
      ["rtl-prove", "RTL-01"],
      ["route-budget", "default"],
      ["memory-promote", "default"],
    ]) {
      const stdout = execFileSync(
        "python3",
        ["-I", "public/releases/vericull_cli.py", svc, "--preset", preset],
        { cwd: SITE, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
      );
      const cliReceipt = JSON.parse(stdout);
      const expectedReceipt =
        svc === "rtl-prove"
          ? doc.rtl_presets.find((r) => r.preset_id === preset)?.expected_receipt
          : doc.suite_presets?.[svc]?.expected_receipt;
      if (!expectedReceipt) {
        throw new Error(`Missing expected_receipt for ${svc} (${preset}) in forensic-dossiers.json`);
      }
      // R3-11 / N6: the exact envelope this iteration must produce: v4.1, this service, the
      // publisher-signed preset result, and the digest of this preset payload.
      const envelopeProblem = suitePresetEnvelopeProblem(cliReceipt, svc, preset, doc, canonicalJsonValue, sha256);
      if (envelopeProblem) throw new Error(`CLI preset ${svc} (${preset}): ${envelopeProblem}`);
      // R5-8: the publisher-signed preset digest is reconstructed here under the schema the
      // preset itself declares. A regenerated v4.1 preset signs the request digest too (hashed
      // from the preset payload in this file); a legacy v4 preset signs service and result only.
      const presetEntry =
        svc === "rtl-prove" ? doc.rtl_presets.find((r) => r.preset_id === preset) : doc.suite_presets[svc];
      const expectedDigest = expectedPresetReceiptDigest(
        expectedReceipt.schema, svc, presetEntry.payload, cliReceipt.result, canonicalJsonValue, sha256
      );
      if (!expectedDigest || expectedDigest !== expectedReceipt.receipt_sha256) {
        throw new Error(
          `CLI preset ${svc} (${preset}) ${expectedReceipt.schema} receipt digest mismatch: ${expectedDigest} != ${expectedReceipt.receipt_sha256}`
        );
      }
      const sigVer = await verifySuiteReceiptWeb(expectedReceipt, doc.signing.public_key_hex);
      if (!sigVer.valid) {
        throw new Error(`Expected receipt Ed25519 signature invalid for ${svc} (${preset})`);
      }
      // V3-12: hash the CLI's own service envelope independently of its declared digest.
      if (suiteEnvelopeDigest(cliReceipt, canonicalJsonValue, sha256) !== cliReceipt.receipt_sha256) {
        throw new Error(`CLI preset ${svc} (${preset}) receipt_sha256 is not the SHA-256 of its canonical service envelope`);
      }
    }
    // V3-12 second pass: sign with a temporary test key (test scope, removed afterwards) and verify the
    // signature the distributed CLI emitted against the public key derived here from the seed.
    const keyDir = mkdtempSync(join(tmpdir(), "vericull-check-testkey-"));
    try {
      const keyFile = join(keyDir, "test-scope-key.json");
      const keyEnv = { ...process.env, VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS: "1" };
      execFileSync("python3", ["-I", "public/releases/vericull_cli.py", "keygen", "--out", keyFile], { cwd: SITE, stdio: "pipe", env: keyEnv });
      const seedHex = JSON.parse(readFileSync(keyFile, "utf8")).seed_hex;
      for (const [svc, preset] of [
        ["audit", "default"],
        ["arena", "default"],
        ["rtl-prove", "RTL-01"],
        ["route-budget", "default"],
        ["memory-promote", "default"],
      ]) {
        const signed = JSON.parse(
          execFileSync("python3", ["-I", "public/releases/vericull_cli.py", svc, "--preset", preset, "--key-file", keyFile], {
            cwd: SITE, env: keyEnv,
            encoding: "utf8",
            stdio: ["ignore", "pipe", "pipe"],
          })
        );
        // R3-11: a valid signature is accepted only on the envelope this iteration expects. One
        // correctly signed receipt for another service, result or request fails here.
        const signedEnvelopeProblem = suitePresetEnvelopeProblem(signed, svc, preset, doc, canonicalJsonValue, sha256);
        if (signedEnvelopeProblem) throw new Error(`CLI-signed preset ${svc} (${preset}): ${signedEnvelopeProblem}`);
        const sigProblems = emittedSuiteSignatureProblems(signed, seedHex, canonicalJsonValue, sha256, {
          createPrivateKey,
          createPublicKey,
          verify: cryptoVerify,
        });
        if (sigProblems.length) throw new Error(`CLI-signed preset ${svc} (${preset}): ${sigProblems.join("; ")}`);
      }
    } finally {
      rmSync(keyDir, { recursive: true, force: true });
    }
    ok.push("Isolated stdlib Python (python3 -I) verifiers & all 5 Suite presets match expected canonical digests & Ed25519 signatures");
    ok.push("All 5 Suite presets: CLI envelope digests recomputed independently, and CLI-emitted test-key signatures verify");
  } catch (e) {
    problems.push(`Python standalone verifier failed:\n${String(e.stderr || e.stdout || e.message)}`);
  }
}

// --- UI defect guards (D-02 / D-11): text-token contrast and minimum font size -----------------
{
  const hexToRgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
  const lin = (c) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  const lum = (h) => {
    const [r, g, b] = hexToRgb(h).map(lin);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const ratio = (a, b) => {
    const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m);
    return (x + 0.05) / (y + 0.05);
  };
  const rootBlock = (css.match(/:root\s*\{([\s\S]*?)\n\}/) || [, ""])[1];
  const tokenOf = (name) => {
    const m = rootBlock.match(new RegExp(`--${name}\\s*:\\s*(#[0-9a-fA-F]{6})\\s*;`));
    return m ? m[1] : null;
  };
  const surfaces = ["parchment", "bone", "linen"];
  const textTokens = ["ink", "mist", "driftwood", "ash", "ember-text", "amber-text", "verdant-text", "crimson-text"];
  for (const t of textTokens) {
    const fg = tokenOf(t);
    if (!fg) {
      check(false, `site.css :root defines text token --${t} as a 6-digit hex`);
      continue;
    }
    for (const s of surfaces) {
      const bg = tokenOf(s);
      if (!bg) {
        check(false, `site.css :root defines surface --${s} as a 6-digit hex`);
        continue;
      }
      const r = ratio(fg, bg);
      check(r >= 4.5, `Text token --${t} ${fg} on --${s} ${bg} is ${r.toFixed(2)}:1 (WCAG AA needs >= 4.5:1)`);
    }
  }
  // Text-size floor. A font-size passes only when its smallest possible size is known and is
  // at least 12px: a px or rem length, clamp() with such a length as its minimum, or inherit.
  // An em or % size depends on the parent. One that shrinks is accepted only on a selector list
  // whose parents are all headings, and is multiplied by the smallest size any rule in the same
  // file gives those headings. Any other value fails, because it cannot be resolved here.
  const lengthPx = (v) => {
    const m = /^(-?\d*\.?\d+)(px|rem)$/.exec(v.trim());
    return m ? parseFloat(m[1]) * (m[2] === "rem" ? 16 : 1) : null;
  };
  const floorPx = (v) => {
    if (v === "inherit") return Infinity;
    const direct = lengthPx(v);
    if (direct !== null) return direct;
    const clamp = /^clamp\(\s*([^,]+),/.exec(v);
    return clamp ? lengthPx(clamp[1]) : null;
  };
  const UA_HEADING_PX = { h1: 32, h2: 24, h3: 18.72, h4: 16, h5: 13.28, h6: 10.72 };
  for (const f of ["styles/site.css", "styles/security.css"]) {
    const src = read(f).replace(/\/\*[\s\S]*?\*\//g, "");
    const rules = [...src.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => ({
      selectors: m[1].split(",").map((s) => s.trim()),
      sizes: [...m[2].matchAll(/(?:^|[;\s])font-size\s*:\s*([^;]+)/g)].map((d) =>
        d[1].trim().replace(/\s*!important$/, "")
      ),
      shorthand: [...m[2].matchAll(/(?:^|[;\s])font\s*:\s*([^;]+)/g)].map((d) => d[1].trim()),
    }));
    const headingFloor = { ...UA_HEADING_PX };
    for (const r of rules) {
      for (const sel of r.selectors) {
        const tag = /(?:^|[\s>+~])(h[1-6])$/.exec(sel);
        if (!tag) continue;
        for (const v of r.sizes) {
          const px = floorPx(v);
          if (px !== null) headingFloor[tag[1]] = Math.min(headingFloor[tag[1]], px);
        }
      }
    }
    const small = [];
    const unresolved = [];
    for (const r of rules) {
      for (const v of r.shorthand) {
        if (v !== "inherit") unresolved.push(`font: ${v}`);
      }
      for (const v of r.sizes) {
        const px = floorPx(v);
        if (px !== null) {
          if (px < 12) small.push(`font-size: ${v}`);
          continue;
        }
        const rel = /^(\d*\.?\d+)(em|%)$/.exec(v);
        if (!rel) {
          unresolved.push(`font-size: ${v}`);
          continue;
        }
        const factor = parseFloat(rel[1]) / (rel[2] === "%" ? 100 : 1);
        if (factor >= 1) continue;
        const parents = r.selectors.map((sel) => /^(h[1-6])\s+\S+$/.exec(sel));
        if (parents.some((p) => !p)) {
          unresolved.push(`font-size: ${v} on ${r.selectors.join(", ")}`);
          continue;
        }
        const least = Math.min(...parents.map((p) => headingFloor[p[1]])) * factor;
        if (least < 12) small.push(`font-size: ${v} on ${r.selectors.join(", ")} (${least.toFixed(2)}px)`);
      }
    }
    check(small.length === 0, `${f} has no font-size below 12px${small.length ? ` (found: ${[...new Set(small)].join("; ")})` : ""}`);
    check(
      unresolved.length === 0,
      `${f} has no font-size whose smallest size cannot be resolved${unresolved.length ? ` (found: ${[...new Set(unresolved)].join("; ")})` : ""}`
    );
  }

  // Copy buttons: the page names what was copied and has the live region that says so.
  for (const pair of pagePairs) {
    for (const rel of [pair.en, pair.ko]) {
      const html = read(rel);
      const buttons = [...html.matchAll(/<button\b[^>]*\bdata-copy-target="([^"]*)"[^>]*>/g)];
      if (buttons.length === 0) continue;
      const bad = buttons.filter(
        (b) => !/\bdata-copied-announce="[^"]+"/.test(b[0]) || !html.includes(`id="${b[1]}"`)
      );
      check(
        bad.length === 0,
        `${rel}: every copy button names what it copied and has its target${bad.length ? ` (missing on: ${bad.map((b) => b[1]).join(", ")})` : ""}`
      );
      check(
        /<p\b[^>]*\bid="copy-status"[^>]*\brole="status"[^>]*\bdata-copy-failed="[^"]+"/.test(html),
        `${rel}: has the copy-status live region with its failure text`
      );
    }
  }
}

// 8. Weakness 4 (site-wide edition, ABI, service-name and package wording) and V7 (cases lab) regression gates.
//    Every expected value is read from the file it describes, never typed in here.
{
  // Inline tags (code, span, a, strong, em) join their text to the neighbours; other tags break words.
  const textOf = (html) => html.replace(/<script\b[\s\S]*?<\/script>/g, " ")
    .replace(/<\/?(?:code|span|a|strong|em|b|i)\b[^>]*>/g, "").replace(/<[^>]+>/g, " ").replace(/&amp;/g, "&").replace(/\s+/g, " ");
  const sitePages = pagePairs.flatMap((pair) => [pair.en, pair.ko]).filter((rel) => !rel.includes("domainre/") && !rel.startsWith("ntsb") && !rel.startsWith("ko/ntsb"));
  const v5man = JSON.parse(read("audit/v5-assurance-manifest.json"));
  const relManifest = JSON.parse(read("releases/manifest.json"));
  const [major, minor] = v5man.version.split(".");
  const line = `${major}.${minor}`;
  const coreVersion = (readFileSync(join(PUB, "scripts/verifier-core.js"), "utf8").match(/^export const VERICULL_VERSION = "([0-9.]+)";$/m) || [])[1];
  const workerRelease = (readFileSync(join(SITE, "src/worker.js"), "utf8").match(/^const VERICULL_RELEASE_VERSION = "([0-9.]+)";$/m) || [])[1];

  // W4-1 edition numbers: no bare v4.0 label; every v4.0.0 on a page is marked as the frozen baseline/core.
  for (const rel of sitePages) {
    const text = textOf(read(rel));
    const bare = text.match(/\bv4\.0(?!\.\d)/g) || [];
    const unmarked = [...text.matchAll(/v4\.0\.0(?! (?:FROZEN|고정))/g)];
    check(bare.length === 0 && unmarked.length === 0, `${rel}: no bare "v4.0" label, and every v4.0.0 is marked as the frozen baseline (W4-1)${bare.length + unmarked.length ? ` (found ${bare.length + unmarked.length})` : ""}`);
  }
  for (const [lang, rel] of [["en", "index.html"], ["ko", "ko/index.html"]]) {
    const html = read(rel);
    check(html.includes(`>vericull-ide v${line} — `) && html.includes(`v${relManifest.version} ${lang === "ko" ? "고정 기준판" : "FROZEN BASELINE"}`) && html.includes(relManifest.released_on),
      `${rel}: window title says v${line} and the pinned-digest heading names v${relManifest.version} as the frozen baseline (W4-1)`);
  }
  for (const rel of ["downloads/index.html", "ko/downloads/index.html"]) {
    check(textOf(read(rel)).includes(`${rel.startsWith("ko") ? "버전" : "VERSION"} ${v5man.version} · MIT OR APACHE-2.0`), `${rel}: release hub heading carries the v5 manifest version ${v5man.version} (W4-1)`);
  }
  for (const rel of ["suite/index.html", "ko/suite/index.html"]) {
    check(read(rel).includes(`<span>v${line} · core ${coreVersion}</span>`), `${rel}: suite badge says v${line} and the browser core version ${coreVersion} (W4-1)`);
  }
  for (const rel of ["docs/index.html", "ko/docs/index.html"]) {
    const text = textOf(read(rel));
    check(text.includes(`version ${coreVersion}`) && text.includes(`release_version ${workerRelease}`),
      `${rel}: /api/v1/health row names version ${coreVersion} and release_version ${workerRelease} as src/worker.js returns them (W4-1)`);
  }

  // W4-2 ABI numbers, read from both published headers.
  const coreH = readFileSync(join(SITE, "include/vericull_core.h"), "utf8");
  const v5H = readFileSync(join(SITE, "include/vericull_core_v5.h"), "utf8");
  const macro = (src, name) => (src.match(new RegExp(`^#define ${name}\\s+([0-9]+)u\\b`, "m")) || [])[1];
  const abi = macro(coreH, "VERICULL_ABI_VERSION"), abi402 = macro(coreH, "VERICULL_ABI_VERSION_402"), abi500 = macro(v5H, "VERICULL_ABI_VERSION_500");
  check(read("releases/vericull_core.h") === coreH && abi === "401" && abi402 === "402" && String(v5man.abi_version) === abi500,
    `public/releases/vericull_core.h is include/vericull_core.h (ABI ${abi}, ${abi402}); include/vericull_core_v5.h ABI ${abi500} matches v5-assurance-manifest.json (W4-2)`);
  for (const rel of ["docs/index.html", "ko/docs/index.html"]) {
    const text = textOf(read(rel));
    const stated = [...text.matchAll(/VERICULL_ABI_VERSION = (\d+)/g)].map((m) => m[1]);
    check(stated.length >= 2 && stated.every((n) => n === abi) && text.includes(`VERICULL_ABI_VERSION_500 = ${abi500}`) && text.includes(`#define VERICULL_ABI_VERSION_402 ${abi402}u`) && new RegExp(`${abi402} ?\\(VERICULL_ABI_VERSION_402\\)`).test(text),
      `${rel}: ABI ${abi} / ${abi402} / ${abi500} as defined in the headers, and says which header ABI ${abi500} belongs to (W4-2)`);
  }
  for (const rel of ["downloads/index.html", "ko/downloads/index.html"]) {
    const text = textOf(read(rel));
    const abis = [...text.matchAll(/\bABI (\d{3})\b/g)].map((m) => m[1]);
    check(abis.length > 0 && abis.every((n) => [abi, abi402, abi500].includes(n)) && text.includes("include/vericull_core_v5.h") && text.includes(`ABI ${abi}/${abi402}`),
      `${rel}: every ABI number is one the headers define, and ABI ${abi500} is tied to include/vericull_core_v5.h (W4-2)`);
  }

  // W4-3 one name for the RTL service; W4-4 one Arena description (vericull/suite.py reports wilson_ci95).
  const suitePy = readFileSync(join(SITE, "vericull/suite.py"), "utf8");
  const arena = {
    en: "Checks required guard markers in submitted approval traces and reports a Wilson 95% interval across the supplied trials.",
    ko: "제출된 승인 로그의 필수 가드 표지를 검사하고, 제공된 시행 결과의 Wilson 95% 신뢰구간을 표시합니다.",
  };
  check(/"wilson_ci95": wilson_ci95/.test(suitePy) && /required_guard/.test(suitePy), "vericull/suite.py arena result carries wilson_ci95 and the required guard marker the Arena line describes (W4-4)");
  for (const rel of sitePages) {
    const text = textOf(read(rel));
    check(!/Dry-Lab RTL (?:& )?(?:Firmware )?Prover|드라이랩/.test(text), `${rel}: the RTL service is called "Dry-Lab RTL Checks" / "Dry-Lab RTL 검사" only (W4-3)`);
  }
  for (const lang of ["en", "ko"]) {
    const pre = lang === "ko" ? "ko/" : "";
    for (const page of ["index.html", "about/index.html", "suite/index.html"]) {
      const html = read(pre + page);
      check(html.includes(arena[lang]) && html.includes(lang === "ko" ? "Dry-Lab RTL 검사" : "Dry-Lab RTL Checks"),
        `${pre}${page}: same Arena description and RTL service name as the suite page (W4-3, W4-4)`);
    }
  }

  // W4-5 standard library for verify/adjudicate; keygen and sign need `cryptography` (as vericull_cli.py enforces).
  const cliSrc = read("releases/vericull_cli.py");
  check(cliSrc.includes("class SigningProviderError") && cliSrc.includes("install the `cryptography` package") && /^dependencies = \[\]$/m.test(readFileSync(join(SITE, "pyproject.toml"), "utf8")),
    "vericull_cli.py refuses keygen/sign without the cryptography package and pyproject.toml declares no dependencies (W4-5 basis)");
  for (const rel of sitePages) {
    const text = textOf(read(rel));
    check(!/zero external packages|외부 패키지 없이 pip install|CLI \(외부 패키지 없음\)|CLI \(zero third-party packages\)/.test(text), `${rel}: no unqualified "zero external packages" claim for the CLI (W4-5)`);
  }
  for (const rel of ["index.html", "ko/index.html", "integrations/index.html", "ko/integrations/index.html", "downloads/index.html", "ko/downloads/index.html"]) {
    const text = textOf(read(rel));
    check(text.includes("cryptography") && /keygen/.test(text) && (text.includes("standard library") || text.includes("표준 라이브러리")),
      `${rel}: says verification runs on the standard library and keygen/sign need cryptography (W4-5)`);
  }

  // W4-6 bundle digest vs file SHA-256, recomputed here with the JavaScript verifier core.
  const fileSha = createHash("sha256").update(readFileSync(join(PUB, "data/forensic-dossiers.json"))).digest("hex");
  const recHashes = doc.dossiers.map((rec) => createHash("sha256").update(buildCanonicalRecordString(rec), "utf8").digest("hex"));
  const bundleMsg = buildBundleMessage(recHashes, doc.signing.bundle_manifest, doc.signing.model_trees_sha256, doc.signing.pattern_catalog_sha256);
  const bundleDigest = createHash("sha256").update(bundleMsg).digest("hex");
  check(bundleDigest === relManifest.canonical_bundle_sha256 && bundleDigest !== fileSha && fileSha === relManifest.artifacts["forensic-dossiers.json"].sha256,
    `bundle digest ${bundleDigest.slice(0, 16)}… recomputed in JS from ${recHashes.length} canonical records differs from the file SHA-256 ${fileSha.slice(0, 16)}… (W4-6)`);
  for (const rel of ["index.html", "ko/index.html", "downloads/index.html", "ko/downloads/index.html"]) {
    const html = read(rel);
    const note = (html.match(/id="bundle-digest-note">([\s\S]*?)<\/p>/) || [])[1] || "";
    check(note.includes(bundleDigest.slice(0, 16)) && note.includes(fileSha) && note.includes("--bundle-hash") && note.includes("VERICULL-BUNDLE-V4.1"),
      `${rel}: explains the bundle digest (canonical bundle message) and prints the file SHA-256 next to it (W4-6)`);
  }

  // W4-7 binary facts, H-00 split, VCSF-36 blocks, timing claim, SDK command, security package hash.
  const bfacts = JSON.parse(read("audit/binary-facts.json")).targets.find((t) => t.id === "vericull-core");
  const nImports = bfacts.imports.length, nCalled = Object.keys(bfacts.core.calls.to_imports_by_symbol).length;
  check(textOf(read("downloads/index.html")).includes(`go to ${nCalled} of its ${nImports} imported symbols. The other ${nImports - nCalled}`) && textOf(read("ko/downloads/index.html")).includes(`임포트 심볼 ${nImports}개 가운데 ${nCalled}개로 갑니다. 나머지 ${nImports - nCalled}개`),
    `downloads: dylib calls go to ${nCalled} of ${nImports} imported symbols, the other ${nImports - nCalled} named (W4-7)`);
  const aman = JSON.parse(read("audit/assurance-manifest.json"));
  for (const rel of ["downloads/index.html", "ko/downloads/index.html"]) {
    const html = read(rel);
    const start = html.indexOf('id="pkg-h00-assurance"');
    const row = html.slice(start, html.indexOf("</article>", start));
    const rowPaths = [...row.matchAll(/href="(\/[^"]+)" download=/g)].map((m) => "public" + m[1]);
    const sealed = Object.keys(aman.artifacts);
    const inRow = sealed.filter((p) => rowPaths.includes(p)).length;
    const outside = rowPaths.filter((p) => !sealed.includes(p)).length;
    const text = textOf(row);
    const want = rel.startsWith("ko") ? [`그 ${sealed.length}개 가운데 ${inRow}개는 이 줄`, `나머지 단추 ${outside}개`] : [`Of those ${sealed.length}, ${inRow} are downloads in this row`, `The other ${outside} downloads in this row`];
    check(want.every((w) => text.includes(w)), `${rel}: H-00 row says how its ${rowPaths.length} downloads relate to the ${sealed.length} sealed artifacts (${inRow} in row, ${outside} outside) (W4-7)`);
  }
  const corePy = readFileSync(join(SITE, "vericull/core.py"), "utf8");
  const featureList = corePy.slice(corePy.indexOf("FEATURE_NAMES_36 = ["), corePy.indexOf("]", corePy.indexOf("FEATURE_NAMES_36 = [")));
  const blocks = [...featureList.matchAll(/# Block ([A-D]) \((\d+)\.\.(\d+)\):/g)].map((m) => `${m[1]}|${m[2]}–${m[3]}`);
  for (const rel of ["docs/index.html", "ko/docs/index.html"]) {
    const text = textOf(read(rel));
    check(blocks.length === 4 && blocks.every((b) => { const [k, r] = b.split("|"); return text.includes(`${k} (${r})`) || text.includes(`${k}(${r})`); }) && !text.includes("four nine-feature groups"),
      `${rel}: VCSF-36 blocks match the four nine-feature blocks commented in vericull/core.py (W4-7)`);
  }
  for (const rel of ["index.html", "ko/index.html"]) {
    const text = textOf(read(rel));
    check(!/sub-millisecond|1밀리초 미만/.test(text) && text.includes("make test") && !/verified with make corpus train test|make corpus train test로 검증/.test(text),
      `${rel}: no unmeasured timing claim; SDK check command is make test as on Downloads (W4-7)`);
  }
  for (const rel of ["downloads/index.html", "ko/downloads/index.html"]) check(read(rel).includes("cd vericull-oss-sdk-v5 &amp;&amp; make test"), `${rel}: SDK check command is make test (W4-7)`);
  for (const rel of ["security/index.html", "ko/security/index.html"]) {
    const html = read(rel);
    const pkg = (html.match(/href="\/downloads\/(vericull-security-v[0-9.]+)\.tar\.gz"/) || [])[1];
    const sha = pkg ? createHash("sha256").update(readFileSync(join(PUB, "downloads", `${pkg}.tar.gz`))).digest("hex") : "";
    check(Boolean(pkg) && html.includes(`<code class="package-sha256">${sha}</code>`) && read(`downloads/${pkg}.sha256`).startsWith(sha + "  "),
      `${rel}: prints the security package SHA-256 ${sha.slice(0, 16)}… that matches the archive and its .sha256 file (W4-7)`);
  }

  // V7 cases lab: internal repository name, display-layer fixes, pinned demo module.
  const labJs = readFileSync(join(PUB, "scripts/wstiger-kernel-lab.js"), "utf8");
  const srcJson = JSON.parse(read("cases/engines/SOURCE.json"));
  const pitMeta = srcJson.js_reference_demos["wstiger-pit-gatekeeper-lab.js"];
  const pitBuf = readFileSync(join(PUB, "scripts/wstiger-pit-gatekeeper-lab.js"));
  check(createHash("sha256").update(pitBuf).digest("hex") === pitMeta.sha256 && pitMeta.scope.includes("unpublished wst-alpha-factory"),
    "V7: PIT demo module bytes match SOURCE.json and its scope marks wst-alpha-factory unpublished");
  for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
    const html = read(rel);
    const text = textOf(html);
    check(!html.includes("wst-alpha-factory") && text.includes(lang === "ko" ? "WSTiger의 미공개 누설 관문" : "WSTiger's unpublished leak gate")
      && (lang === "ko" ? text.includes("네 번째 탭은 WebAssembly가 아닙니다.") : text.includes("The fourth tab is not WebAssembly.")),
      `V7 ${rel}: no internal repository name, gate described as unpublished, first paragraph split`);
  }
  const lab = await import(new URL("../public/scripts/wstiger-kernel-lab.js", import.meta.url).href);
  const rejected = { status: 3, verify_code: -1, verify_name: "NOT_RUN_SOLVER_REJECTED", verify_primal_res: 0, verify_dual_res: 0, verify_dual_sign_viol: 0, verify_gap: 0 };
  const koLine = lab.formatCore24Verify(rejected, true, "1e-6"), enLine = lab.formatCore24Verify(rejected, false, "1e-6");
  const g3 = { gate_id: "G3", detail: "ge_count=0/16, p_perm=0.0588" };
  check((koLine.match(/=미실행/g) || []).length === 4 && (enLine.match(/=not run/g) || []).length === 4 && !koLine.includes("0.00e+0") && !enLine.includes("0.00e+0"),
    "V7: Core 24 faults rejected before solve print the verifier residuals as 미실행 / not run");
  check(lab.formatPitScope(true).includes("G4–G6·PIT2·PIT5") && !/Leak|omitted/.test(lab.formatPitScope(true)) && lab.formatPitScope(false).includes("G4–G6, PIT2, PIT5")
      && lab.formatPitCheckDetail(g3, { g3NullShifts: 16, g3PermPVal: 0.0588 }, true).includes("p ≤ 0.10, 이동 16회, 가장 작은 값 1/17")
      && lab.formatPitCheckDetail(g3, { g3NullShifts: 16, g3PermPVal: 0.0588 }, false).includes("pass if p ≤ 0.10; 16 shifts, smallest possible p = 1/17"),
    "V7: Tab 4 scope line is Korean on /ko/, lists G4–G6·PIT2·PIT5, and the G3 line states p ≤ 0.10 with 16 shifts (1/17)");
  const subset = new Set(readFileSync(join(SITE, "tools/fonts/subset-chars.txt"), "utf8"));
  const labMissing = [...new Set(labJs.match(/[가-힣]/g) || [])].filter((ch) => !subset.has(ch));
  check(labMissing.length === 0, `V7: every Hangul syllable in wstiger-kernel-lab.js is in the Korean font subset${labMissing.length ? ` (missing ${labMissing.join("")})` : ""}`);
}

// 9. Stage 1 front end: tiered openness, GALENOS before APOSTOLUS, Sillok and SIMUL records, in-card
//    Ed25519 receipt re-verification, the external triage ledger, Core 21 Rev 3 and DomainRE v0.10.0 ELF.
{
  const textOf9 = (html) => html.replace(/<script[\s\S]*?<\/script>/g, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
  const subset9 = new Set(readFileSync(join(SITE, "tools/fonts/subset-chars.txt"), "utf8"));
  const pinned = (rel, hex, bytes) => {
    const data = readFileSync(join(PUB, rel));
    return sha256(data) === hex && (bytes === undefined || data.length === bytes);
  };
  // S1-1 Core 21 Rev 3: the two artifacts, SOURCE.json registration and its 30 native parity rows.
  const src9 = JSON.parse(read("cases/engines/SOURCE.json"));
  check(
    pinned("cases/engines/core21_rev3.wasm", "e5c9d43e1009585dce7821fbd27f637210a7660b71d3cfb98e0bf10025b5ad18", 91092)
      && pinned("cases/engines/core21_rev3.mjs", "45033c42b7b49c94aeb6e01ab0da911c12b2af1061c20223230395888d8b3c8c", 8115)
      && src9.artifacts["core21_rev3.wasm"]?.sha256 === "e5c9d43e1009585dce7821fbd27f637210a7660b71d3cfb98e0bf10025b5ad18"
      && src9.core21_rev3?.source_visibility === "closed-frozen-header" && src9.core21_rev3.tier === 2
      && Object.keys(src9.core21_rev3.frozen_header_sha256 || {}).length === 2 && /^[0-9a-f]{64}$/.test(src9.wrapper_source_sha256["entry/wasm_core21_rev3.cpp"] || "")
      && (src9.native_parity.core21_rev3 || []).length === 30 && src9.native_parity.core21_rev3.every((row) => row.native_bytes_identical === true && /^[0-9a-f]{64}$/.test(row.frame_sha256)),
    "S1-1 Core 21 Rev 3: core21_rev3.wasm (e5c9d43e…, 91,092 B) and .mjs (45033c42…) pinned, SOURCE.json marks the frozen header closed (Tier 2) with 30 native parity rows"
  );
  {
    const create = (await import(new URL("../public/cases/engines/core21_rev3.mjs", import.meta.url).href)).default;
    const m = await create();
    let same = 0;
    for (const row of src9.native_parity.core21_rev3) {
      const r = JSON.parse(m.UTF8ToString(m._c21r3_run_delta_bench(row.n, row.width, row.seed, row.fault)));
      const frame = new Uint8Array(m.HEAPU32.buffer, m._c21r3_frame(), r.compressed_bytes);
      const decoded = new Uint8Array(m.HEAPU32.buffer, m._c21r3_decoded(), r.output_fnv1a64 === null ? 0 : r.n_values * 4);
      if (r.status === row.status && sha256(frame) === row.frame_sha256 && sha256(decoded) === row.output_sha256
          && (row.fault === 0 ? r.roundtrip_exact === true : r.fault_detected === true)) same += 1;
    }
    check(same === 30, `S1-1 Core 21 Rev 3: the shipped .wasm reproduces ${same}/30 pinned native frame and decoded SHA-256 rows (normal exact, 1-bit flip and width-33 tamper rejected)`);
  }
  const lab9 = read("scripts/wstiger-kernel-lab.js"), worker9 = read("cases/engines/kernel-worker.mjs");
  check(worker9.includes('getEngine("c21r3", "core21_rev3.mjs", "core21_rev3.wasm")') && lab9.includes('callWorker("core21_rev3_bench"') && lab9.includes('setReceipt("core21-rev3"')
      && ["cases/index.html", "ko/cases/index.html"].every((rel) => { const h = read(rel); return h.includes('<option value="rev3">') && h.includes('id="lab-c21r3-run"') && h.includes('id="lab-c21r3-f1"') && h.includes('id="lab-c21r3-f2"'); }),
    "S1-1 Core 21 Rev 3: the Core 21 tab has the Rev 3 mode wired to the SHA-checked worker, its two faults and the run receipt");
  for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
    const text = textOf9(read(rel));
    check(lang === "en"
      ? ["1.347x", "3.840x", "3.31x", "0.91-0.93x", "42/42", "function and bit-exactness only"].every((w) => text.includes(w))
      : ["1.347배", "3.840배", "3.31배", "0.91–0.93배", "42/42건", "기능과 비트 일치만 검증"].every((w) => text.includes(w)),
      `S1-1 ${rel}: Rev 3 states that the browser run checks function and bit-exactness, and gives the native 1.347–3.840x lower bounds with the 3.31x ratio and 0.91–0.93x constant-column limits`);
  }

  // S1-2 tiered openness and the order of the business cards.
  for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
    const html = read(rel);
    const pos = (id) => html.indexOf(`id="${id}"`);
    check(["tier-1", "tier-2", "tier-3"].every((id) => pos(id) > 0) && ["Core 24 v6.8", "Core 21 Rev 3", "DomainRE v0.10.0", "GALENOS C11"].every((w) => html.slice(pos("tier-2"), pos("tier-3")).includes(w)),
      `S1-2 ${rel}: three openness tiers, with Core 24 v6.8, Core 21 Rev 3, DomainRE v0.10.0 and the GALENOS C11 kernel in Tier 2`);
    check(pos("case-galenos") > 0 && pos("case-galenos") < pos("case-apostolus") && pos("case-sillok") > 0 && pos("case-simul") > 0,
      `S1-2 ${rel}: the GALENOS card comes before APOSTOLUS, and Sillok and SIMUL have cards`);
    const card = (id) => (html.match(new RegExp(`<article class="case-card" id="${id}">([\\s\\S]*?)</article>`)) || ["", ""])[1];
    const g = textOf9(card("case-galenos")), s = textOf9(card("case-sillok")), u = textOf9(card("case-simul")), w = textOf9(card("case-wstiger"));
    check(["66", "28", "galenos-c11-kernel", "NOT_CLEARED_DRY_LAB_ONLY", "omics11_63", "PhysioNet", "IRB"].every((x) => g.includes(x)),
      `S1-2 ${rel}: GALENOS card names the 66 units, 28 at D5/L5, the C11 kernel, PhysioNet stewardship, NOT_CLEARED_DRY_LAB_ONLY, IRB and the omics11_63 misses`);
    check(["2,796", "4,866", "978,945", "SLH-DSA-SHAKE-192s", "sillok.risconlabs.com", "2,296"].every((x) => s.includes(x)),
      `S1-2 ${rel}: Sillok card gives the 2,796-row chain, 4,866 RFC 3161 tokens, Bitcoin block 978,945, 13 SLH-DSA anchors, the public portal and the missing OTS file of row 2,296`);
    check(["10/10", "EPERM", "BLOCK", "PS256", "CONDITIONAL_ACCEPT", "WORM"].every((x) => u.includes(x)) && ["207.27M", "13,423/13,423", "24.02%", "Lean 4"].every((x) => w.includes(x)),
      `S1-2 ${rel}: SIMUL card has the 10/10 Seatbelt refusals, the BLOCK outcome, the HSM PS256 release and its limits; WSTiger card has A8b, A9 and M1`);
  }

  // S1-3 in-card receipt re-verification: mirrored module, manifest pins, and all 24 verdicts in WebCrypto.
  const mirror9 = read("scripts/family-gates.js");
  check(mirror9 === "// Written by tools/render_pages.py from src/family-gates.js; only the import paths differ. Do not edit.\n"
      + readFileSync(join(SITE, "src/family-gates.js"), "utf8").replace(/"\.\.\/public\/scripts\//g, '"./'),
    "S1-3 receipts: /scripts/family-gates.js is src/family-gates.js with only its import paths changed");
  const rman = JSON.parse(read("cases/receipts/manifest.json"));
  const rkey = JSON.parse(read("cases/receipts/demo_verifier_pubkey.json"));
  check(rkey.is_production_publisher_key === false && rkey.private_key_retained === false && rkey.demo_public_key_hex !== rkey.production_publisher_public_key_hex
      && rkey.production_publisher_public_key_hex.startsWith("418f3ba9") && pinned("cases/receipts/demo_verifier_pubkey.json", rman.verifier_key.sha256),
    "S1-3 receipts: the verifier key is the offline demo key (is_production_publisher_key false, no private key), separate from the production publisher key 418f3ba9…");
  {
    const { reverifyReceipt } = await import(new URL("../public/scripts/cases-receipt-verifier.js", import.meta.url).href);
    let right = 0, files = 0;
    for (const [business, entry] of Object.entries(rman.businesses)) {
      for (const [kind, rec] of Object.entries(entry.receipts)) {
        if (pinned(`cases/receipts/${business}/${rec.file}`, rec.sha256, rec.bytes) && pinned(`cases/receipts/${business}/${rec.payload}`, entry.payloads[rec.payload].sha256)) files += 1;
        const out = await reverifyReceipt(JSON.parse(read(`cases/receipts/${business}/${rec.file}`)), JSON.parse(read(`cases/receipts/${business}/${rec.payload}`)), rman.verifier_key.demo_public_key_hex);
        const expectedKind = { pass: ["VERIFIED_VALID", "PASS"], gate_fail: ["VERIFIED_VALID", "FAIL"], tampered: ["SIGNATURE_INVALID", undefined], tampered_sig: ["SIGNATURE_INVALID", undefined] }[kind];
        if (out.verdict === expectedKind[0] && out.verdict === rec.expect.verdict && out.gate_status === expectedKind[1]) right += 1;
      }
    }
    check(Object.keys(rman.businesses).length === 6 && files === 24 && right === 24,
      `S1-3 receipts: 6 businesses × 4 receipts pinned (${files}/24) and re-verified in WebCrypto: PASS and GATE_FAIL VERIFIED_VALID with gate replay, body and signature tampers SIGNATURE_INVALID (${right}/24)`);
  }
  for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
    const html = read(rel);
    const widgets = [...html.matchAll(/data-receipt-business="([a-z-]+)"/g)].map((x) => x[1]).sort();
    check(JSON.stringify(widgets) === JSON.stringify(Object.keys(rman.businesses).sort()) && html.includes(`data-sha256="${sha256(readFileSync(join(PUB, "cases/receipts/manifest.json")))}"`)
        && html.includes("<code>is_production_publisher_key: false</code>") && html.includes("<code>418f3ba9…</code>") && html.includes('<script type="module" src="/scripts/cases-receipt-verifier.js"></script>'),
      `S1-3 ${rel}: six receipt widgets, the manifest SHA-256, and the offline-demo-key boundary next to the production key 418f3ba9…`);
  }

  // S1-4 external triage ledger.
  const triage = JSON.parse(read("cases/external-triage.json"));
  const expectedVerdicts = {
    "EXT-TRIAGE-001": "FALSE_POSITIVE",
    "EXT-TRIAGE-002": "CONFIRMED_VULN",
    "EXT-TRIAGE-003": "CONFIRMED_VULN",
    "EXT-TRIAGE-004": "PARTIAL_SCOPE",
    "EXT-TRIAGE-005": "CONFIRMED_VULN",
    "EXT-TRIAGE-006": "CONFIRMED_VULN",
    "EXT-TRIAGE-007": "FALSE_POSITIVE",
  };
  const expectedTargets = ["anchore/grype#3941", "rust-lang/cargo#17853", "anchore/grype#3979", "valkey-io/valkey#5756", "openssl/openssl#34239", "aquasecurity/trivy#11833", "anchore/grype#3984"];
  check(Object.entries(expectedVerdicts).every(([id, v]) => (triage.entries.find((e) => e.case_id === id) || {}).presealed_verdict === v)
      && JSON.stringify(triage.entries.map((e) => e.case_id)) === JSON.stringify(Object.keys(expectedVerdicts))
      && JSON.stringify(triage.entries.map((e) => e.target)) === JSON.stringify(expectedTargets)
      && triage.entries.every((e) => /^[0-9a-f]{64}$/.test(e.line_sha256) && /^[0-9a-f]{64}$/.test(e.commit_sha256) && e.resolution === "PENDING_UPSTREAM"
        && e.issue_url.startsWith(`https://github.com/${e.target.split("#")[0]}/`) && e.issue_url.endsWith(`/${e.target.split("#")[1]}`))
      && new Set(triage.entries.map((e) => e.line_sha256)).size === 7 && new Set(triage.entries.map((e) => e.commit_sha256)).size === 7
      && triage.updated_utc === "2026-12-06T12:09Z"
      && triage.entries.slice(4).every((e) => e.sealed_date === "2026-12-06" && e.resolve_by === "2027-01-05" && e.pr_url === null && typeof e.verdict_note === "string" && e.verdict_note.startsWith("Source-verified in ")),
    "S1-4 external-triage.json: 7 entries in order with their targets, full 64-hex line and commit SHA-256, all PENDING_UPSTREAM; presealed verdicts match the sealed records (EXT-TRIAGE-001=FALSE_POSITIVE, 002/003=CONFIRMED_VULN, 004=PARTIAL_SCOPE, 005 openssl#34239=CONFIRMED_VULN, 006 trivy#11833=CONFIRMED_VULN, 007 grype#3984=FALSE_POSITIVE)");
  // Per-row pairing: each case_id must sit in exactly one <tr> whose own cells carry that entry's target, language,
  // pre-sealed verdict and line_sha256 prefix, so swapping two rows' verdicts (or case IDs) fails.
  const triageCells = (tr) => [...tr.matchAll(/<td\b[^>]*>([\s\S]*?)<\/td>/g)].map((c) => c[1]);
  const triageRowsPaired = (tableHtml) => {
    const trs = [...tableHtml.matchAll(/<tr><td[\s\S]*?<\/tr>/g)].map((x) => x[0]);
    return trs.length === triage.entries.length && triage.entries.every((e) => {
      const mine = trs.filter((tr) => triageCells(tr)[0] === `<code>${e.case_id}</code>`);
      if (mine.length !== 1) return false;
      const c = triageCells(mine[0]);
      return c.length === 8
        && c[1] === `<a href="${e.issue_url}" target="_blank" rel="noopener noreferrer">${e.target}</a>`
        && c[2] === e.language
        && c[3] === `<code>${e.presealed_verdict}</code>`
        && c[6] === `<code class="triage-hash" title="${e.line_sha256}">${e.line_sha256.slice(0, 16)}…</code>`;
    });
  };
  for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
    const html = read(rel);
    const table = (html.match(/<table class="dom-table triage-table" id="external-triage-table">([\s\S]*?)<\/table>/) || ["", ""])[1];
    const rows = [...table.matchAll(/<tr><td/g)].length;
    // Mutation self-test: swapping the EXT-TRIAGE-001 and EXT-TRIAGE-002 case IDs between their rows must fail the pairing.
    const swapped = table.replace("<code>EXT-TRIAGE-001</code>", "<code>EXT-TRIAGE-TMP</code>").replace("<code>EXT-TRIAGE-002</code>", "<code>EXT-TRIAGE-001</code>").replace("<code>EXT-TRIAGE-TMP</code>", "<code>EXT-TRIAGE-002</code>");
    const swappedVerdicts = table.replace("<code>FALSE_POSITIVE</code>", "<code>VERDICT-TMP</code>").replace("<code>CONFIRMED_VULN</code>", "<code>FALSE_POSITIVE</code>").replace("<code>VERDICT-TMP</code>", "<code>CONFIRMED_VULN</code>");
    check(triageRowsPaired(table) && swapped !== table && !triageRowsPaired(swapped) && swappedVerdicts !== table && !triageRowsPaired(swappedVerdicts),
      `S1-4 ${rel}: every triage row pairs its own case_id with its exact target, language, pre-sealed verdict and line_sha256 prefix (swapping EXT-TRIAGE-001/002 case IDs or verdicts fails)`);
    check(triage.resolved_count === 0 && triage.open_presealed_count === 7 && triage.entries.length === 7 && rows === 7
        && triage.entries.every((e) => html.includes(e.commit_sha256))
        && textOf9(html).includes("RESOLVED: 0 · PRE-SEALED OPEN: 7") && expectedTargets.every((tg) => table.includes(`>${tg}</a>`)) && html.includes("sillok.risconlabs.com/api/chain"),
      `S1-4 ${rel}: external triage ledger renders RESOLVED 0 and the 7 pre-sealed entries (grype#3941, cargo#17853, grype#3979, valkey#5756, openssl#34239, trivy#11833, grype#3984) with verdict, language, line and commit SHA-256`);
  }

  // F2 regression gates: Tier 2 openness forms, Stage 2 intro/accounting/PQ counts, verified-bytes-only WASM loading, reqSeq.
  {
    const pq = { rows: "2,860", tail: "74", at: "2026-12-06 03:30 UTC" };
    for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
      const html = read(rel);
      const tier2 = textOf9(html.slice(html.indexOf('id="tier-2"'), html.indexOf('id="tier-3"')));
      const deep = textOf9(html.slice(html.indexOf('id="deep-audit-tracks"'), html.indexOf("</table>", html.indexOf('id="deep-audit-table"'))));
      check(lang === "en"
        ? ["frozen source closed: Core 24 v6.8 and Core 21 Rev 3", "pure-Python engine in engine.zip alongside the separately loaded Capstone WASM disassembler", "this source is not closed", "it does not run in this browser"].every((w) => tier2.includes(w)) && !tier2.includes("the frozen source stays closed: Core 24 v6.8, Core 21 Rev 3, DomainRE")
        : ["동결 소스 비공개: Core 24 v6.8과 Core 21 Rev 3", "순수 Python 엔진을 담은 engine.zip과 별도로 내려받는 Capstone WASM 명령어 디코더", "이 소스는 비공개가 아닙니다", "이 브라우저에서 실행하지 않습니다"].every((w) => tier2.includes(w)) && !tier2.includes("명령어 디코더를 담은 engine.zip"),
        `F2 ${rel}: Tier 2 separates closed compiled .wasm (Core 24 v6.8, Core 21 Rev 3), the readable pure-Python engine.zip alongside separately loaded Capstone WASM (DomainRE v0.10.0) and records-only GALENOS`);
      check((lang === "en"
          ? ["(C11, C++20, Python and Z3)", "13/13 normal and rigged controls", "identity check on all 20 years", `${pq.rows}-row chain`, `the next ${pq.tail} rows`, pq.at, "0e75fb74"]
          : ["(C11, C++20, Python과 Z3)", "정상·조작 대조 13/13개", "20년 전체 항등식 검사", `체인 ${pq.rows}행`, `이후 ${pq.tail}행`, pq.at, "0e75fb74"]).every((w) => deep.includes(w))
          && !deep.includes("12/12") && !deep.includes("2,797") && !deep.includes("(C11, C++20, Z3)") && !deep.includes("(C11·C++20·Z3)"),
        `F2 ${rel}: Stage 2 intro names C11, C++20, Python and Z3; accounting controls 13/13 with the 20-year identity check; PQ replica ${pq.rows} rows, ${pq.tail}-row unsigned tail, receipt ${pq.at}`);
    }
    const w = read("cases/engines/kernel-worker.mjs");
    check(w.includes("export async function instantiateVerified(") && w.includes("WebAssembly.instantiate(verifiedBytes, imports)") && w.includes("await instantiateVerified(glue.default, wasmBytes)") && !/glue\.default\(\s*\{\s*wasmBinary/.test(w),
      "F2 kernel-worker.mjs: every WASM loader instantiates only the SHA-256-verified bytes through instantiateWasm (no wasmBinary-only path that the glue ignores)");
    const v = read("scripts/cases-receipt-verifier.js");
    check(v.includes("export function createCardRunner(") && v.includes("const seq = ++reqSeq;") && v.includes("if (seq !== reqSeq) return { applied: false, seq };"),
      "F2 cases-receipt-verifier.js: per-card monotonic reqSeq, a superseded click never writes its result");
  }

  // S1-5 deep audit tracks.
  for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
    const html = read(rel);
    const table = (html.match(/id="deep-audit-table">([\s\S]*?)<\/table>/) || ["", ""])[1];
    check([...table.matchAll(/<tr><td/g)].length === 6 && ["FN 22", "69.14%", "61.05", "100/100", "7,642.59", "2,167"].every((w) => table.includes(w)),
      `S1-5 ${rel}: six Stage 2 kernels with favourable and unfavourable numbers (Juliet FN 22, F1 69.14%, 61.05x covariance understatement, 100/100 KKT, IEEE 14-bus, Copenhagen Re 2,167)`);
  }

  // S1-5b Stage 2 AWS Seoul (ap-northeast-2) cloud results: the receipt summary and the audited figures, failures included.
  {
    const s2 = JSON.parse(read("cases/stage2-cloud-results.json"));
    const t = Object.fromEntries((s2.tracks || []).map((x) => [x.track, x]));
    const v6 = t["06"]?.verdicts || {};
    const ev = t["02"]?.blind_accuracy_eval || {};
    check(s2.region === "ap-northeast-2" && JSON.stringify(Object.keys(t)) === JSON.stringify(["01", "02", "03", "04", "05", "06"])
        && s2.cost?.total_usd === 5.09 && s2.cost?.cap_usd === 124 && s2.cost?.share_of_cap_percent === 4.11
        && s2.cost?.ephemeral_instances_launched === 9 && s2.cost?.ephemeral_instances_terminated === 9
        && s2.cost?.after_teardown?.running_instances === 0 && s2.cost?.after_teardown?.orphan_ebs_volumes === 0 && s2.cost?.after_teardown?.stage2_security_groups === 0
        && s2.audit_trail?.sillok_chain === "https://sillok.risconlabs.com/api/chain"
        && s2.audit_trail.rounds?.[0]?.verdict === "NEEDS_FIX" && s2.audit_trail.rounds[0].sillok?.seq === 2888
        && s2.audit_trail.rounds[0].sillok.line_sha256 === "4748096daecc180c80349999e77ae9adb53fa727b7f42cde5aae93e8e728668a"
        && s2.audit_trail.rounds[0].sillok.report_sha256 === "827ccfa6f196647819ab2bd641af6977bd0f2078a339e47d8e59e96140137c33"
        && s2.audit_trail.rounds[1]?.verdict === "ACCEPT" && s2.audit_trail.rounds[1].sillok?.seq === 2900
        && s2.audit_trail.rounds[1].sillok.line_sha256 === "b614cd517d67d2baa58a7c65bd87f2f7186822fd32df9998dc0fbc5fa90dfbf7"
        && s2.audit_trail.rounds[1].sillok.report_sha256 === "7c003fbcf4eb617c37a1791ae9b619611bc4a50aa4a33b2d20e225b6309ee9f1"
        && s2.audit_trail.rounds[1].checks_passed === 7 && s2.audit_trail.rounds[1].checks_total === 7
        && s2.audit_trail.rounds.length === 4 && JSON.stringify(s2.audit_trail.rounds.map((r) => r.round)) === JSON.stringify(["R1", "R2", "Wave3-R1", "Wave3-R2"])
        && s2.audit_trail.rounds[2].verdict === "NEEDS_FIX" && s2.audit_trail.rounds[2].sillok?.seq === 3033
        && s2.audit_trail.rounds[2].sillok.line_sha256 === "15552cb4aa75da1ea143b73dcd4c173e384a53a3f3fef69225e28252a2702cad"
        && s2.audit_trail.rounds[2].sillok.report_sha256 === "07e580c9b366f6cd1b9f667ee3def71c81f757f2c6670cf0403dec61b5d60e13"
        && s2.audit_trail.rounds[3].verdict === "ACCEPT" && s2.audit_trail.rounds[3].sillok?.seq === 3039
        && s2.audit_trail.rounds[3].sillok.line_sha256 === "e9a782e850c9427c704ac758795728137f721f4a940184ce790517f1e63ca042"
        && s2.audit_trail.rounds[3].sillok.report_sha256 === "119988e3e3134768599e17d146f7d37673419fd0fb06d3a8bbcfa679363700e4"
        && s2.audit_trail.rounds[3].checks_passed === 4 && s2.audit_trail.rounds[3].checks_total === 4
        && !("sha256_note" in s2) && !/sha256_prefix/.test(JSON.stringify(s2)),
      "S1-5b stage2-cloud-results.json: ap-northeast-2, tracks 01..06, Waves 1-3 $5.09 of $124 (4.11%), 9/9 ephemeral instances terminated, 0 running / 0 orphan EBS / 0 Stage 2 SGs, Codex R1 NEEDS_FIX (Sillok seq 2888, line_sha256 4748096d…) -> R2 ACCEPT 7/7 (Sillok seq 2900, line_sha256 b614cd51…), Wave 3 R1 NEEDS_FIX (Sillok seq 3033, line_sha256 15552cb4…) -> R2 ACCEPT 4/4 (Sillok seq 3039, line_sha256 e9a782e8…), no 8-hex prefixes");
    {
      const HEX64 = /^[0-9a-f]{64}$/;
      const keyHashes = {
        "01 before source": [t["01"]?.before_patch?.source_sha256, "4bc114a21b2d6a6eded9dc0c5ca9115fc16e57f1414be2ddbea38a9641691785"],
        "01 after source": [t["01"]?.after_patch?.source_sha256, "0f11d3a41773ef110b10ec6fb8ecf1c5a0be8b0157c0010be078e860a7b43c12"],
        "01 x86_64 binary": [t["01"]?.after_patch?.x86_64_binary_sha256, "7556e086f2be95665f13f61abe8e82cc81c38738e2149fd97a3f625ae2dda56d"],
        "01 arm64 binary": [t["01"]?.after_patch?.arm64_binary_sha256, "e1f12396c4ea251876f8abbefb7760012f261382fab6cab9318dd81db3e898bf"],
        "02 output": [t["02"]?.pipeline?.output_sha256, "74b0889d718fe4057ccc3d821d3ed2af19c522767ccf0295ce2eb12c18cf89ea"],
        "02 model manifest": [t["02"]?.inputs?.model_manifest_sha256, "ab130ab9aa2d1cdd615b9f81b793a94c8681d712d18467bc32cee501a9a10f4e"],
        "02 blind 200": [ev.blind_200_sha256, "773ea95d964c67fda5e581c4a7c6901e0f8881a0c9f5fe1dc209201860e6f190"],
        "02 blind judge": [ev.blind_judge_sha256, "7c9ff0c7029e3995660727d543015134761a67407fe2af2911321ea6aca5029d"],
        "05 cloud_mesh.py": [t["05"]?.cloud_mesh_py_sha256, "25b45929aa6483201f1c5483bd31320bee60ec027a943de9217091e0e82af08b"],
        "05 generate_meshes.py": [t["05"]?.generate_meshes_py_sha256, "40b7ccd0b82a07c81d60d796189870c989791b683b15c619891693e192302884"],
        "06 leo_conjunction_audit.c": [t["06"]?.leo_conjunction_audit_c_sha256, "1b333cb1d0f7a4a804e20d658ff8661d66391d219c54f96cac2b9559f0f2a3b6"],
        "06 catalog_offload.py": [t["06"]?.catalog_offload_py_sha256, "af15bb6c68cf749a220353f5b646f197c9ee9bca64199f0e5df437c7613a048d"],
        "R1 line": [s2.audit_trail?.rounds?.[0]?.sillok?.line_sha256, "4748096daecc180c80349999e77ae9adb53fa727b7f42cde5aae93e8e728668a"],
        "R1 report": [s2.audit_trail?.rounds?.[0]?.sillok?.report_sha256, "827ccfa6f196647819ab2bd641af6977bd0f2078a339e47d8e59e96140137c33"],
        "R2 line": [s2.audit_trail?.rounds?.[1]?.sillok?.line_sha256, "b614cd517d67d2baa58a7c65bd87f2f7186822fd32df9998dc0fbc5fa90dfbf7"],
        "R2 report": [s2.audit_trail?.rounds?.[1]?.sillok?.report_sha256, "7c003fbcf4eb617c37a1791ae9b619611bc4a50aa4a33b2d20e225b6309ee9f1"],
        "Wave3-R1 line": [s2.audit_trail?.rounds?.[2]?.sillok?.line_sha256, "15552cb4aa75da1ea143b73dcd4c173e384a53a3f3fef69225e28252a2702cad"],
        "Wave3-R1 report": [s2.audit_trail?.rounds?.[2]?.sillok?.report_sha256, "07e580c9b366f6cd1b9f667ee3def71c81f757f2c6670cf0403dec61b5d60e13"],
        "Wave3-R2 line": [s2.audit_trail?.rounds?.[3]?.sillok?.line_sha256, "e9a782e850c9427c704ac758795728137f721f4a940184ce790517f1e63ca042"],
        "Wave3-R2 report": [s2.audit_trail?.rounds?.[3]?.sillok?.report_sha256, "119988e3e3134768599e17d146f7d37673419fd0fb06d3a8bbcfa679363700e4"],
        "02 v2 model manifest": [t["02"]?.v2_wave3?.inputs?.model_manifest_sha256, "6d0844868e5fec87a216791f3f282e037657bd7852f83d49b696d26de5d8b5ac"],
        "02 v2 output": [t["02"]?.v2_wave3?.pipeline?.output_sha256, "7d99b376013e70ee21bca5a18d99ec1be01db0c8202ec9a922967ae337709061"],
        "02 v2 output gz": [t["02"]?.v2_wave3?.pipeline?.gz_sha256, "36bff8c7ae914f6356219a67235732454be3994dde62116ac6fcec1dd779f4d8"],
        "02 v2 paired": [t["02"]?.v2_wave3?.paired_eval_on_blind_200?.paired_sha256, "b1d041fbdccc4eb41b8883f50fbfe83f2539b094e3719015eac6fb466940862b"],
        "02 v2 blind holdout": [t["02"]?.v2_wave3?.holdout_200_eval?.blind_holdout_sha256, "c5f774e94a83a1bee6681d936a1a8230d425712a3b65d4774a1c9b163fddc8a1"],
        "02 v2 judge holdout": [t["02"]?.v2_wave3?.holdout_200_eval?.judge_holdout_sha256, "983aa6cf336a3b5f22e223d530eee2bdf8c6a2cb40fe8a78476efe99c391a314"],
        "06 robotics_cbf_batch.cpp": [t["06"]?.wave3_robotics_cbf_qp?.source_sha256?.robotics_cbf_batch_cpp, "c6a75d68ae56b959524da7e21978d1991847751f4c10c85ecceedaedf568859c"],
        "06 core24_qp_capi.cpp": [t["06"]?.wave3_robotics_cbf_qp?.source_sha256?.core24_qp_capi_cpp, "a53a484993659c4a7288d39cd9feda1a82bc2474054b4f85eea88c53ca53ddfb"],
        "06 qp_kkt_verify.c": [t["06"]?.wave3_robotics_cbf_qp?.source_sha256?.qp_kkt_verify_c, "da8954867dd378c46c18aefdc0eec21f9d222267e82f20535ff925f6fa76c5ac"],
      };
      const badHashes = Object.entries(keyHashes).filter(([, [got, want]]) => typeof got !== "string" || !HEX64.test(got) || got !== want).map(([k]) => k);
      check(badHashes.length === 0 && t["05"]?.wave1_ten_thousand_node_seconds === 8.29 && !("seconds" in (t["05"] || {})) && !("ten_thousand_node_seconds" in (t["05"] || {})),
        `S1-5b stage2-cloud-results.json: ${Object.keys(keyHashes).length} key hashes are full 64-hex SHA-256 and match the verified values; Track 05 names 8.29 s as wave1_ten_thousand_node_seconds` +
          (badHashes.length ? ` (bad: ${JSON.stringify(badHashes)})` : ""));
    }
    {
      // Every number in the receipt, pinned exactly: mutating any one of them fails closed (self-tested below over every numeric leaf).
      const stage2Pins = (s2) => {
      const t = Object.fromEntries((s2.tracks || []).map((x) => [x.track, x]));
      const v6 = t["06"]?.verdicts || {};
      const ev = t["02"]?.blind_accuracy_eval || {};
      const c = s2.cost || {}, td = c.after_teardown || {};
      const r1 = s2.audit_trail?.rounds?.[0] || {}, r2 = s2.audit_trail?.rounds?.[1] || {};
      const b1 = t["01"]?.before_patch || {}, a1 = t["01"]?.after_patch || {};
      const i2 = t["02"]?.inputs || {}, p2 = t["02"]?.pipeline || {}, pw = ev.population_weighted || {};
      const r3 = t["03"]?.rfc4180_strict || {}, g3 = t["03"]?.pg_copy_recheck || {};
      const j4 = t["04"]?.joint_exceedances || {};
      const m5 = t["05"]?.max_relative_residuals || {}, k5 = t["05"]?.caveat || {};
      const f6 = t["06"]?.r2_audit_finding || {};
      const w3r1 = s2.audit_trail?.rounds?.[2] || {}, w3r2 = s2.audit_trail?.rounds?.[3] || {};
      const v2 = t["02"]?.v2_wave3 || {}, v2p = v2.pipeline || {}, v2h = v2.holdout_200_eval || {}, v2c = v2h.v2c_hybrid_and || {};
      const leo3 = t["06"]?.v3_wave3_leo || {}, cbf = t["06"]?.wave3_robotics_cbf_qp || {};
      const wb = c.wave_breakdown_usd || {};
      return {
        // Wave 3 (audited ACCEPT at Sillok seq 3039): whole-object pins, so every leaf of the new blocks is exact.
        "audit.rounds": [(s2.audit_trail?.rounds || []).map((r) => r.round), ["R1", "R2", "Wave3-R1", "Wave3-R2"]],
        "audit.Wave3-R1": [[w3r1.verdict, w3r1.sillok?.seq], ["NEEDS_FIX", 3033]],
        "audit.Wave3-R2": [[w3r2.verdict, w3r2.sillok?.seq, w3r2.checks_passed, w3r2.checks_total, w3r2.report], ["ACCEPT", 3039, 4, 4, "stage2/cloud_results/wave3_v2/codex_astra_wave3_hostile_audit_r2.md"]],
        "cost.waves": [c.waves, ["Wave 1", "Wave 2", "Wave 3"]],
        "cost.wave_breakdown_usd": [wb, { wave1: 2.7138, wave2: 0.1116, wave3: 2.2667 }],
        "cost.wave_breakdown_sum": [Math.round((wb.wave1 + wb.wave2 + wb.wave3) * 1e4) / 1e4, 5.0921],
        "cost.share_recomputed": [Math.round((c.estimated_usd_unrounded / c.cap_usd) * 1e4) / 100, 4.11],
        "cost.estimate_basis": [c.estimate_basis, "AWS Seoul on-demand rates ($1.20208/hr for g6.2xlarge) x billed seconds across 9 ephemeral instances; the estimate includes EC2, EBS and public IPv4 charges (Wave 3: EC2 $2.2228 + EBS $0.0347 + public IPv4 $0.0092 = $2.2667); rounded to $5.09; not the final invoice"],
        "cost.ephemeral_instances": [[c.ephemeral_instances_launched, c.ephemeral_instances_terminated], [9, 9]],
        "cost.receipt": [c.receipt, "stage2/cloud_results/wave3_v2/aws_cost_reconciliation_wave3.json"],
        "teardown.stage2_key_pairs": [td.stage2_key_pairs, 0],
        "02.v2_wave3.inputs": [v2.inputs, { input_sha256_ok: [27, 27], model: "Qwen2.5-Coder-3B-Instruct", model_files_sha256_ok: [12, 12], model_manifest_sha256: "6d0844868e5fec87a216791f3f282e037657bd7852f83d49b696d26de5d8b5ac" }],
        "02.v2_wave3.pipeline": [v2p, { rows_completed: 51342, rows_total: 51342, seconds: 5741.83, output: "file-reviews-v2.jsonl",
          output_sha256: "7d99b376013e70ee21bca5a18d99ec1be01db0c8202ec9a922967ae337709061", gz_sha256: "36bff8c7ae914f6356219a67235732454be3994dde62116ac6fcec1dd779f4d8",
          structural_logic: 34729, structural_other: 16613, model_logic: 46065, model_other: 5277, consensus_logic: 34218, consensus_other: 4766, disagreement_review_queue: 12358, exact_corpus_consensus_percent: 75.93 }],
        "02.v2_wave3.pipeline_sums": [[v2p.structural_logic + v2p.structural_other, v2p.model_logic + v2p.model_other, v2p.consensus_logic + v2p.consensus_other + v2p.disagreement_review_queue,
          Math.round(((v2p.consensus_logic + v2p.consensus_other) / v2p.rows_total) * 1e4) / 100], [51342, 51342, 51342, 75.93]],
        "02.v2_wave3.paired_eval_on_blind_200": [v2.paired_eval_on_blind_200, { n: 200, paired_sha256: "b1d041fbdccc4eb41b8883f50fbfe83f2539b094e3719015eac6fb466940862b", v1_acc_percent: 47.5, v1_kappa: -0.05,
          v2a_structural: { acc_percent: 83.5, f1_percent: 86.19, kappa: 0.6572, mcnemar_b: 85, mcnemar_c: 13, mcnemar_p_exact: 3.98e-14 },
          v2b_3b_instruct: { acc_percent: 67.5, recall_percent: 98.29, f1_percent: 77.97, kappa: 0.2506, fp: 63, mcnemar_b: 69, mcnemar_c: 29, mcnemar_p_exact: 6.57e-5 },
          v2c_hybrid_and: { acc_percent: 83.5, precision_percent: 85, recall_percent: 87.18, f1_percent: 86.08, kappa: 0.6584, mcnemar_b: 84, mcnemar_c: 12, mcnemar_p_exact: 1.83e-14 } }],
        "02.v2_wave3.holdout_200_eval": [v2h, { n: 200, seed: 20261207, grader: "Codex gpt-6.2-astra (2 physically isolated read-only sessions)",
          disjointness_unit: "file_change_id", file_change_id_overlap_with_wave2: 0, diff_sha256_overlap_with_wave2: 2, shared_commits_with_wave2: 22, shared_commit_rows: 78,
          blind_holdout_sha256: "c5f774e94a83a1bee6681d936a1a8230d425712a3b65d4774a1c9b163fddc8a1", judge_holdout_sha256: "983aa6cf336a3b5f22e223d530eee2bdf8c6a2cb40fe8a78476efe99c391a314",
          v2a_structural: { sample_acc_percent: 90.5, sample_kappa: 0.7994, pop_acc_percent: 87.72, pop_ci95_percent: [81.76, 93.68], pop_f1_percent: 90.49, pop_kappa: 0.7358 },
          v2b_3b_instruct: { sample_acc_percent: 81.5, sample_kappa: 0.63, pop_acc_percent: 68.39, pop_ci95_percent: [59.97, 76.82], pop_recall_percent: 99.65, pop_f1_percent: 78.68, pop_kappa: 0.2687 },
          v2c_hybrid_and: { sample_tp: 65, sample_fp: 13, sample_fn: 2, sample_tn: 120, sample_acc_percent: 92.5, sample_kappa: 0.8383, pop_acc_percent: 88.13, pop_ci95_percent: [82.19, 94.07], pop_precision_percent: 83.33, pop_recall_percent: 99.65, pop_f1_percent: 90.76, pop_kappa: 0.7452 },
          strict_commit_disjoint_sensitivity_n122: { n: 122, v2a_acc_percent: 90.16, v2a_kappa: 0.8045, v2b_acc_percent: 80.33, v2b_kappa: 0.6152, v2c_acc_percent: 91.8, v2c_f1_percent: 91.38, v2c_kappa: 0.8361 },
          receipt: "stage2/cloud_results/wave3_v2/accuracy_eval_v2_holdout_200.json" }],
        "02.v2_wave3.holdout_sums": [[v2c.sample_tp + v2c.sample_fp + v2c.sample_fn + v2c.sample_tn, ((v2c.sample_tp + v2c.sample_tn) / v2h.n) * 100, v2h.n - v2h.shared_commit_rows], [200, 92.5, 122]],
        "02.v2_wave3.keys": [Object.keys(v2), ["inputs", "pipeline", "paired_eval_on_blind_200", "holdout_200_eval"]],
        "06.name": [t["06"]?.name, "Space & robotics: LEO conjunction screening + Core 24 v6.8 CBF-QP batch"],
        "06.v3_wave3_leo": [leo3, { shards: 4, pairs_per_shard: 1000, unique_pair_ids: 4000, distinct_non_id_inputs: 4000, bucket_to_verdict_mismatches: 0, wall_seconds: 12.893,
          verdicts: { SCREENED_SAFE: 2400, CONJUNCTION_ALERT: 600, COVARIANCE_UNDERESTIMATION_REJECT: 400, SENSITIVITY_CHECK_INCOMPLETE_REJECT: 200, INVALID_INPUT: 200, OUTSIDE_SCREENING_DOMAIN: 200 },
          resolves_prior_r2_finding: true, receipt: "stage2/cloud_results/wave3_v2/receipt_06_cloud_leo_v3.json" }],
        "06.v3_wave3_leo.verdict_sum": [Object.values(leo3.verdicts || {}).reduce((a, b) => a + b, 0), 4000],
        "06.wave3_robotics_cbf_qp": [cbf, { engine: "Core 24 v6.8 (wstiger-cpp-kernels) + C11 qp_kkt_verify", trajectories: 1000, steps_per_trajectory: 100, total_qp_solves_and_kkt_checks: 100000, kkt_verified_pass: 100000,
          continuous_barrier_violations: 0, min_segment_h_m2: 0.00458902088872, max_primal_residual: 0, max_dual_residual: 9.99755833675e-13, max_duality_gap: 9.99936244916e-13, max_step_ms: 0.558325, wall_seconds: 2.2602,
          forged_commands_tested: 1000, forged_commands_rejected: 1000, closing_estop_tested: 1000, closing_estop_infeasible: 1000,
          scope_note: "Verifies solver-level CORE24_PRIMAL_INFEASIBLE detection (1,000/1,000); physical actuator stopping command transmission and braking kinematics are outside solver scope.",
          source_sha256: { robotics_cbf_batch_cpp: "c6a75d68ae56b959524da7e21978d1991847751f4c10c85ecceedaedf568859c", core24_qp_capi_cpp: "a53a484993659c4a7288d39cd9feda1a82bc2474054b4f85eea88c53ca53ddfb", qp_kkt_verify_c: "da8954867dd378c46c18aefdc0eec21f9d222267e82f20535ff925f6fa76c5ac" },
          receipt: "stage2/cloud_results/wave3_v2/receipt_06_cloud_robotics_cbf.json" }],
        "06.wave3_robotics_cbf_qp.bounds": [[cbf.trajectories * cbf.steps_per_trajectory, cbf.max_dual_residual <= 1e-12, cbf.max_duality_gap <= 1e-12, cbf.min_segment_h_m2 > 0], [100000, true, true, true]],
        "summary.tracks": [s2.summary?.tracks, 6],
        "audit.R1.seq": [r1.sillok?.seq, 2888], "audit.R2.seq": [r2.sillok?.seq, 2900],
        "audit.R2.checks_passed": [r2.checks_passed, 7], "audit.R2.checks_total": [r2.checks_total, 7],
        "cost.total_usd": [c.total_usd, 5.09], "cost.total_usd_is_estimate": [c.total_usd_is_estimate, true],
        "cost.estimated_usd_unrounded": [c.estimated_usd_unrounded, 5.0921], "cost.cap_usd": [c.cap_usd, 124],
        "cost.share_of_cap_percent": [c.share_of_cap_percent, 4.11],
        "teardown.running_instances": [td.running_instances, 0], "teardown.orphan_ebs_volumes": [td.orphan_ebs_volumes, 0],
        "teardown.stage2_security_groups": [td.stage2_security_groups, 0], "teardown.attached_existing_ebs_volumes": [td.attached_existing_ebs_volumes, 2],
        "audit.api_line_hash_field": [s2.audit_trail?.api_line_hash_field, "lineSha256"],
        "01.before.x86_64.runs": [b1.x86_64?.runs, 5], "01.before.x86_64.passed": [b1.x86_64?.passed, 0], "01.before.x86_64.failed": [b1.x86_64?.failed, 5],
        "01.before.x86_64.welch_t_range": [b1.x86_64?.welch_t_range, [-104.55, -103.48]], "01.before.x86_64.exit_code": [b1.x86_64?.exit_code, 1],
        "01.before.arm64.runs": [b1.arm64?.runs, 5], "01.before.arm64.passed": [b1.arm64?.passed, 5], "01.before.arm64.failed": [b1.arm64?.failed, 0],
        "01.before.x86_64.ct_memcmp_safe_max_abs_t": [b1.x86_64?.ct_memcmp_safe_max_abs_t, 0.7927],
        "01.before.arm64.ct_scalar_select_safe_max_abs_t": [b1.arm64?.ct_scalar_select_safe_max_abs_t, 1.2222],
        "01.before.arm64.ct_memcmp_safe_max_abs_t": [b1.arm64?.ct_memcmp_safe_max_abs_t, 1.5026],
        "01.before.arm64.no_unscoped_max_abs_t": ["max_abs_t" in (b1.arm64 || {}), false],
        "01.after.objdump": [a1.objdump, { function: "ct_scalar_select_safe", x86_64: { branches: 0, cmov: 0 }, arm64: { branches: 0, cmov: 0 } }],
        "01.after.runs": [a1.runs, 10], "01.after.passed": [a1.passed, 10], "01.after.failed": [a1.failed, 0], "01.after.exit_code": [a1.exit_code, 0],
        "01.after.x86_64_ct_scalar_select_safe_max_abs_t": [a1.x86_64_ct_scalar_select_safe_max_abs_t, 1.3411],
        "01.after.x86_64_ct_memcmp_safe_max_abs_t": [a1.x86_64_ct_memcmp_safe_max_abs_t, 0.7105],
        "01.after.arm64_ct_scalar_select_safe_max_abs_t": [a1.arm64_ct_scalar_select_safe_max_abs_t, 2.2073],
        "01.after.arm64_ct_memcmp_safe_max_abs_t": [a1.arm64_ct_memcmp_safe_max_abs_t, 2.5835],
        "01.after.no_unscoped_max_abs_t": ["x86_64_max_abs_t" in a1 || "arm64_max_abs_t" in a1, false],
        "01.after.cpu_steal_delta_ticks": [a1.cpu_steal_delta_ticks, 0], "01.after.no_bare_cpu_steal": ["cpu_steal" in a1, false],
        "02.inputs.input_sha256_ok": [i2.input_sha256_ok, [27, 27]], "02.inputs.model_files_sha256_ok": [i2.model_files_sha256_ok, [10, 10]],
        "02.inputs.model_weight_files": [i2.model_weight_files, 1], "02.inputs.no_model_sha256_ok": ["model_sha256_ok" in i2, false],
        "02.rows_completed": [p2.rows_completed, 51342], "02.rows_total": [p2.rows_total, 51342], "02.seconds": [p2.seconds, 2820],
        "02.static_hunk_match": [p2.static_hunk_match, 37635], "02.static_hunk_match_percent": [p2.static_hunk_match_percent, 73.3],
        "02.postimage_mismatch": [p2.postimage_mismatch, 13377], "02.postimage_mismatch_percent": [p2.postimage_mismatch_percent, 26.1],
        "02.osv_joined": [p2.osv_joined, 47342], "02.nvd_joined": [p2.nvd_joined, 51342],
        "02.eval.n": [ev.n, 200], "02.eval.tp": [ev.tp, 56], "02.eval.fp": [ev.fp, 44], "02.eval.fn": [ev.fn, 61], "02.eval.tn": [ev.tn, 39],
        "02.eval.sample_accuracy_percent": [ev.sample_accuracy_percent, 47.5], "02.eval.sample_cohens_kappa": [ev.sample_cohens_kappa, -0.05],
        "02.eval.pw.accuracy_percent": [pw.accuracy_percent, 43.95], "02.eval.pw.accuracy_ci95_percent": [pw.accuracy_ci95_percent, [36.57, 51.33]],
        "02.eval.pw.recall_percent": [pw.recall_percent, 27.38], "02.eval.pw.cohens_kappa": [pw.cohens_kappa, -0.0382],
        "02.outcome": [t["02"]?.outcome, "V1_DISQUALIFIED_V2_HYBRID_PASS"],
        "02.verdict_note": [["43.95%", "kappa -0.0382", "51,342", "over-flags", "68.39%", "kappa 0.2687", "87.72%", "kappa 0.7358", "88.13% [82.19-94.07%]", "F1 90.76%", "kappa 0.7452", "n=122: 91.80%", "kappa 0.8361"].filter((w) => !(t["02"]?.verdict_note || "").includes(w)), []],
        "03.inputs.files": [t["03"]?.inputs?.files, 33], "03.inputs.sha256_ok": [t["03"]?.inputs?.sha256_ok, [33, 33]], "03.inputs.gigabytes": [t["03"]?.inputs?.gigabytes, 65.09],
        "03.rfc4180.files_total": [r3.files_total, 33], "03.rfc4180.files_passed": [r3.files_passed, 14], "03.rfc4180.files_failed": [r3.files_failed, 19],
        "03.rfc4180.failed_after_row": [r3.failed_after_row, 90], "03.rfc4180.failed_on_data_row": [r3.failed_on_data_row, 91],
        "03.rfc4180.local_smoke_row_cap": [r3.local_smoke_row_cap, 64], "03.rfc4180.example_file": [r3.example_file, "courts-2026-09-30"],
        "03.pg_copy.files_rechecked_and_passed": [g3.files_rechecked_and_passed, 19], "03.pg_copy.courts_pg_copy_rows": [g3.courts_pg_copy_rows, 3361],
        "03.pg_copy.combined_files_passed": [g3.combined_files_passed, 33], "03.pg_copy.combined_files_total": [g3.combined_files_total, 33],
        "03.pg_copy.combined_rows": [g3.combined_rows, 229511178],
        "03.pg_copy.combined_width_errors": [g3.combined_width_errors, 0], "03.no_pg_copy_escaping": ["pg_copy_escaping" in (t["03"] || {}), false],
        "03.passed_sum": [(r3.files_passed ?? NaN) + (g3.files_rechecked_and_passed ?? NaN), 33],
        "04.shards": [t["04"]?.shards, 32], "04.years_per_shard": [t["04"]?.years_per_shard, 1000000], "04.simulated_years": [t["04"]?.simulated_years, 32000000],
        "04.seconds": [t["04"]?.seconds, 15], "04.gaussian.count": [j4.gaussian?.count, 108141], "04.gaussian.z": [j4.gaussian?.z_vs_quadrature, -0.7673],
        "04.student_t3.count": [j4.student_t3?.count, 216923], "04.student_t3.z": [j4.student_t3?.z_vs_quadrature, -1.6843],
        "04.ratio_t_over_gaussian": [j4.ratio_t_over_gaussian, 2.0059],
        "05.wave1_ten_thousand_node_seconds": [t["05"]?.wave1_ten_thousand_node_seconds, 8.29],
        "05.tolerance": [t["05"]?.tolerance, "absolute residual <= 1e-10 * scale (relative residual <= 1e-10, cloud_mesh.py)"],
        "05.max_rel.force": [m5.force, 5.99e-13], "05.max_rel.moment": [m5.moment, 2.42e-13], "05.max_rel.nodal": [m5.nodal, 6.34e-15], "05.max_rel.energy": [m5.energy, 1.86e-14],
        "05.caveat.nodes": [k5.nodes, 10001], "05.caveat.absolute_moment_residual_kNm": [k5.absolute_moment_residual_kNm, 2.692e-8], "05.caveat.moment_scale_kNm": [k5.moment_scale_kNm, 111100],
        "05.fault_controls": [t["05"]?.fault_controls, [{ fault: "buckling", verdict: "REJECT", exit_code: 1 }, { fault: "mechanism", verdict: "MECHANISM_OR_ILL_CONDITIONED", exit_code: 1 }]],
        "05.generated_meshes_archived": [t["05"]?.generated_meshes_archived, 5], "05.generated_meshes_sha256_ok": [t["05"]?.generated_meshes_sha256_ok, [5, 5]],
        "06.shards": [t["06"]?.shards, 4], "06.pairs_per_shard": [t["06"]?.pairs_per_shard, 1000],
        "06.unique_pair_ids": [t["06"]?.unique_pair_ids, 4000], "06.duplicate_ids_across_shards": [t["06"]?.duplicate_ids_across_shards, 0],
        "06.no_old_pair_keys": ["unique_pairs" in (t["06"] || {}) || "duplicates_across_shards" in (t["06"] || {}), false],
        "06.verdicts": [v6, { SCREENED_SAFE: 2023, CONJUNCTION_ALERT: 600, COVARIANCE_UNDERESTIMATION_REJECT: 400, INVALID_INPUT: 400, OUTSIDE_SCREENING_DOMAIN: 377, SENSITIVITY_CHECK_INCOMPLETE_REJECT: 200 }],
        "06.verdict_sum": [Object.values(v6).reduce((a, b) => a + b, 0), 4000],
        "06.caveat.distinct_non_id_inputs": [t["06"]?.caveat?.distinct_non_id_inputs, 3602],
        "06.r2.mislabelled_bucket_rows": [f6.mislabelled_bucket_rows, 200], "06.r2.mislabelled_bucket_comment_verdict": [f6.mislabelled_bucket_comment_verdict, "OUTSIDE_SCREENING_DOMAIN"],
        "06.r2.mislabelled_bucket_actual_verdict": [f6.mislabelled_bucket_actual_verdict, "INVALID_INPUT"],
        "06.r2.actual_outside_screening_domain_rows": [f6.actual_outside_screening_domain_rows, 377], "06.r2.actual_outside_screening_domain_source_comment": [f6.actual_outside_screening_domain_source_comment, "SCREENED_SAFE"],
        "06.r2.receipt_counts_match_execution": [f6.receipt_counts_match_execution, true],
      };
      };
      const badPinsOf = (obj) => Object.entries(stage2Pins(obj)).filter(([, [got, want]]) => JSON.stringify(got) !== JSON.stringify(want)).map(([k]) => k);
      const pins = stage2Pins(s2);
      const badPins = badPinsOf(s2);
      check(badPins.length === 0 && (ev.tp + ev.tn) / ev.n === 0.475 && ev.tp + ev.fp + ev.fn + ev.tn === ev.n,
        `S1-5b stage2-cloud-results.json: all ${Object.keys(pins).length} key values pinned exactly (Waves 1-3 estimated $5.09 from $5.0921 = 2.7138 + 0.1116 + 2.2667 of $124 = 4.11%, 9/9 ephemeral instances terminated, teardown 0/0/0 + 0 key pairs + 2 attached EBS kept; Track 01 ct_scalar_select_safe max |t| 1.2222 / 1.3411 / 2.2073, ct_memcmp_safe max |t| 0.7927 / 1.5026 / 0.7105 / 2.5835, t -104.55..-103.48; Track 02 51,342 rows, 56/44/61/39, 47.50%, kappa -0.05, 43.95% [36.57, 51.33]; Track 03 14 strict + 19 pg-copy = 33, row 90 / data row 91, 3,361; Track 04 32,000,000 years; Track 05 8.29 s, residuals; Track 06 2023/600/400/400/377/200, 3,602, R2 bucket 200 -> INVALID_INPUT, 377 from SCREENED_SAFE comment; Wave 3 Track 02 v2a 87.72% / v2b 68.39% / v2c 88.13% [82.19, 94.07] F1 90.76% kappa 0.7452, paired McNemar 84/12 p 1.83e-14, strict commit-disjoint n=122 91.80%; Track 06 LEO v3 4,000/4,000 distinct, 0 bucket mismatches, CBF-QP 100,000/100,000 KKT, 1,000/1,000 forged rejected, 1,000/1,000 solver-level PRIMAL_INFEASIBLE)` +
          (badPins.length ? ` (bad: ${JSON.stringify(badPins)})` : ""));
      // Mutation self-test: change each numeric leaf of the receipt by +1, one at a time; every single mutation must break a pin.
      const numericLeaves = [];
      const walkNumeric = (node, path) => {
        if (typeof node === "number") numericLeaves.push(path);
        else if (node && typeof node === "object") for (const [k, v] of Object.entries(node)) walkNumeric(v, [...path, k]);
      };
      walkNumeric(s2, []);
      const escaped = numericLeaves.filter((path) => {
        const mutated = structuredClone(s2);
        let o = mutated;
        for (const k of path.slice(0, -1)) o = o[k];
        o[path.at(-1)] += 1;
        return badPinsOf(mutated).length === 0;
      }).map((path) => path.join("."));
      check(badPins.length === 0 && numericLeaves.length >= 234 && escaped.length === 0,
        `S1-5b stage2-cloud-results.json: ${numericLeaves.length - escaped.length}/${numericLeaves.length} numeric leaves fail closed when mutated one at a time (100% required, including summary.tracks, combined_files_total, generated_meshes_archived, the 4 ct_memcmp_safe max |t| and every Wave 3 leaf under cost, v2_wave3, v3_wave3_leo and wave3_robotics_cbf_qp)` +
          (escaped.length ? ` (unpinned: ${JSON.stringify(escaped)})` : ""));
    }
    // Per-item pins: each FEM relative residual with its own quantity, and each LEO verdict label with its own count, in both languages.
    const fem = {
      en: ["force 5.99e-13", "moment 2.42e-13", "nodal 6.34e-15", "energy 1.86e-14"],
      ko: ["하중 5.99e-13", "moment 2.42e-13", "절점 6.34e-15", "에너지 1.86e-14"],
    };
    const leo = ["SCREENED_SAFE 2,023", "CONJUNCTION_ALERT 600", "COVARIANCE_UNDERESTIMATION_REJECT 400", "INVALID_INPUT 400", "OUTSIDE_SCREENING_DOMAIN 377", "SENSITIVITY_CHECK_INCOMPLETE_REJECT 200"];
    // Wave 3 claims on the rendered page (Track 02 before/after and limits, Track 06 LEO v3 and the robot CBF-QP batch), in both languages.
    const leo3 = ["SCREENED_SAFE 2,400", "CONJUNCTION_ALERT 600", "COVARIANCE_UNDERESTIMATION_REJECT 400", "SENSITIVITY_CHECK_INCOMPLETE_REJECT 200", "INVALID_INPUT 200", "OUTSIDE_SCREENING_DOMAIN 200"];
    const wave3 = {
      en: ["Wave 3 follow-up: Tracks 02 and 06", "Qwen2.5-Coder-3B-Instruct (input hashes 27/27, model files 12/12 SHA-256 matched)", "51,342/51,342 rows again", "5,741.83 s", "7d99b376",
           "deterministic structural rules and no model", "given the file name and a chat template", "only when v2a and v2b both do", "seed 20261207, two isolated read-only grading sessions",
           "Over-flags: recall 99.65%, F1 78.68%", "It is not used on its own", "Passes. F1 90.49%", "Passes. Precision 83.33%, recall 99.65%, F1 90.76%",
           "disjoint from the Wave 2 sample by file_change_id (0 shared)", "that is the unit of disjointness", "2 diffs (by SHA-256) and 22 commits appear in both samples", "78 holdout rows belong to those commits",
           "On the 122 rows whose commits are not in the Wave 2 sample", "v2a 90.16% (κ 0.8045), v2b 80.33% (κ 0.6152) and v2c 91.80% (F1 91.38%, κ 0.8361)", "TP 65, FP 13, FN 2, TN 120 (accuracy 92.50%, κ 0.8383)",
           "Paired with v1 (47.50%) on the Wave 2 blind 200: v2a 83.50%, v2b 67.50% with 63 false positives (precision about 65%, recall 98.29%), v2c 83.50% (precision 85.00%, recall 87.18%, F1 86.08%, κ 0.6584)",
           "exact McNemar test of v2c against v1 gives b = 84, c = 12, p = 1.83e-14", "does not show the model improving on the rules", "agree on 38,984 (75.93%: logic 34,218, other 4,766)", "the remaining 12,358 go to a review queue",
           "4,000 pairs in 12.89 s", "4,000/4,000 distinct inputs (3,602 before)", "0 bucket-to-verdict mismatches", "closes the R2 audit finding above", `${leo3.join(", ")}.`,
           "Core 24 v6.8 (wstiger-cpp-kernels) solved 1,000 trajectories × 100 steps = 100,000 QPs", "C11 KKT verifier passed 100,000/100,000 in 2.26 s (slowest step 0.558 ms)", "0 continuous barrier violations", "+0.004589 m²",
           "largest primal residual 0, dual residual 9.998e-13 and duality gap 9.999e-13 (both ≤ 1e-12)", "1,000/1,000 forged commands were rejected", "in 1,000/1,000 closing emergency-stop cases the solver returned CORE24_PRIMAL_INFEASIBLE",
           "this verifies detection at the solver level only", "outside the solver's scope and were not tested"],
      ko: ["3차 실행 후속: 영역 02와 06", "Qwen2.5-Coder-3B-Instruct(입력 해시 27/27, 모델 파일 12/12 SHA-256 일치)", "51,342/51,342행을 5,741.83초에 다시 처리", "7d99b376",
           "모델 없이 구조 규칙만 쓰는 결정적 방식", "파일 이름과 chat template을 준 3B-Instruct", "v2a와 v2b가 모두 logic", "seed 20261207, 서로 격리된 읽기 전용 채점 세션 2개",
           "과다 검출: 재현율 99.65%, F1 78.68%", "단독으로 쓰지 않습니다", "통과. F1 90.49%", "통과. 정밀도 83.33%, 재현율 99.65%, F1 90.76%",
           "file_change_id 기준으로 분리되어 있습니다(공유 0건)", "분리 단위가 file_change_id", "diff 2개(SHA-256 기준)와 commit 22개는 두 표본에 함께 들어 있고", "홀드아웃 78행이 이 commit에 속합니다",
           "commit을 공유하지 않는 122행만 보면", "v2a 90.16%(κ 0.8045), v2b 80.33%(κ 0.6152), v2c 91.80%(F1 91.38%, κ 0.8361)", "TP 65, FP 13, FN 2, TN 120(정확도 92.50%, κ 0.8383)",
           "v2a 83.50%, v2b 67.50%(오탐 63건, 정밀도 약 65%, 재현율 98.29%), v2c 83.50%(정밀도 85.00%, 재현율 87.18%, F1 86.08%, κ 0.6584)",
           "정확 McNemar 검정은 b = 84, c = 12, p = 1.83e-14", "모델이 규칙보다 정확하다고", "38,984행(75.93%: logic 34,218, other 4,766)", "나머지 12,358행은 검토 대기열로 보냅니다",
           "4,000건을 12.89초에 다시 돌렸습니다", "입력 4,000/4,000개가 서로 다릅니다(이전 3,602개)", "묶음과 판정 불일치 0건", "R2 감사 지적을 해소했습니다", `${leo3.join(", ")}.`,
           "Core 24 v6.8(wstiger-cpp-kernels)로 주행 경로 1,000개 × 100단계 = QP 100,000개", "C11 KKT 검증기가 100,000/100,000개를 통과로 판정했습니다(2.26초, 가장 느린 단계 0.558 ms)", "연속 구간 barrier 위반 0건", "+0.004589 m²",
           "최대 원시 잔차 0, dual 잔차 9.998e-13, duality gap 9.999e-13(둘 다 1e-12 이하)", "위조 명령 1,000/1,000개를 거부", "비상 정지 상황 1,000/1,000개에서 솔버가 CORE24_PRIMAL_INFEASIBLE",
           "솔버 단계의 검출만 확인했습니다", "솔버 범위 밖이라 시험하지 않았습니다"],
    };
    const stale = ["Not run", "Not submitted", "not submitted", "Awaiting approval", "waiting for approval", "No cloud job was submitted", "Cloud offload", "미실행", "승인 대기", "제출하지 않음", "승인을 기다립니다", "클라우드 실행안"];
    for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
      const html = read(rel);
      const band = html.slice(html.indexOf('id="deep-audit-tracks"'), html.indexOf("</section>", html.indexOf('id="deep-audit-tracks"')));
      const text = textOf9(band);
      const head = (band.match(/<thead>([\s\S]*?)<\/thead>/) || ["", ""])[1];
      const words = lang === "en"
        ? ["AWS Seoul run (ap-northeast-2)", "Waves 1 to 3 together cost an estimated $5.09 against a $124 cap (4.11%)", "an estimated $5.0921 (Wave 1 $2.7138, Wave 2 $0.1116, Wave 3 $2.2667)", "All 9/9 ephemeral instances were terminated", "0 Stage 2 key pairs",
           "Sillok seq 3033, line_sha256 15552cb4aa75da1ea143b73dcd4c173e384a53a3f3fef69225e28252a2702cad", "Sillok seq 3039, line_sha256 e9a782e850c9427c704ac758795728137f721f4a940184ce790517f1e63ca042", "R2 ACCEPT with 4/4 checks passed", "3B-Instruct model on its own still over-flags",
           ...wave3.en, "not the final invoice", "The estimate includes EC2, EBS and public IPv4 charges (Wave 3: EC2 $2.2228 + EBS $0.0347 + public IPv4 $0.0092 = $2.2667)", "0 orphaned (unattached) EBS volumes", "2 volumes attached to existing stopped instances were kept",
           "Sillok seq 2888, line_sha256 4748096daecc180c80349999e77ae9adb53fa727b7f42cde5aae93e8e728668a", "Sillok seq 2900, line_sha256 b614cd517d67d2baa58a7c65bd87f2f7186822fd32df9998dc0fbc5fa90dfbf7", "https://sillok.risconlabs.com/api/chain", "API field lineSha256", "7/7 checks passed",
           "4bc114a2", "0f11d3a4", "failed 5/5 runs", "t = -103.48 to -104.55", "ct_scalar_select_safe max |t| 1.2222", "ct_memcmp_safe max |t| 0.7927 on x86_64 and 1.5026 on arm64", "objdump of ct_scalar_select_safe", "10/10 runs pass",
           "ct_scalar_select_safe max |t| 1.3411 on x86_64 and 2.2073 on arm64", "ct_memcmp_safe max |t| 0.7105 on x86_64 and 2.5835 on arm64", "ct_memcmp_safe stays at max |t| ≤ 2.5835", "CPU steal delta 0 ticks over the measurement window",
           "10/10 model files (1 weight file)", "51,342/51,342 rows", "74b0889d", "TP 56, FP 44, FN 61, TN 39", "accuracy 47.50%", "κ -0.0500", "43.95%", "recall 27.38%", "disqualified as a standalone triage classifier",
           "14 of 33 files passed and 19 broke", "failed after 90 rows (on data row 91)", "The 19 failed files were re-verified", "all 3,361 rows", "33/33 files (14 strict + 19 pg-copy)", "229,511,178 rows", "0 width errors", "defaults to pg-copy",
           "32,000,000 simulated years", "108,141", "216,923", "2.0059x",
           "Wave 1 c7i.4xlarge 10,001-node solve took 8.29 s", "absolute residual ≤ 1e-10 × scale (relative residual ≤ 1e-10)", "5.99e-13", "2.692e-8 kNm", "111,100 kNm", "MECHANISM_OR_ILL_CONDITIONED",
           ...fem.en, `Largest relative residuals: ${fem.en.join(", ")}.`, ...leo, `${leo.join(", ")}.`,
           "4,000 LEO conjunction pairs with 4,000 unique pair IDs (0 duplicate IDs across shards)", "2,023", "3,602 inputs differ", "R2 audit finding", "200-row control bucket", "The receipt counts match what actually ran"]
        : ["AWS Seoul 실측(ap-northeast-2)", "1~3차 실행 비용은 합계 추정 $5.09", "$124의 4.11%", "추정 $5.0921", "1차 $2.7138, 2차 $0.1116, 3차 $2.2667", "임시 인스턴스 9/9개를 모두 종료", "2단계 key pair 0개",
           "실록 seq 3033, line_sha256 15552cb4aa75da1ea143b73dcd4c173e384a53a3f3fef69225e28252a2702cad", "실록 seq 3039, line_sha256 e9a782e850c9427c704ac758795728137f721f4a940184ce790517f1e63ca042", "R2 ACCEPT, 검사 4/4 통과", "3B-Instruct 모델 단독은 과다 검출이 남았고",
           ...wave3.ko, "최종 청구액이 아닙니다", "EC2, EBS, 공인 IPv4 요금을 포함하고 최종 청구액이 아닙니다", "3차 내역은 EC2 $2.2228 + EBS $0.0347 + 공인 IPv4 $0.0092 = $2.2667입니다", "미연결 EBS 디스크 0개(기존 중지 인스턴스 연결 2개 유지)",
           "실록 seq 2888, line_sha256 4748096daecc180c80349999e77ae9adb53fa727b7f42cde5aae93e8e728668a", "실록 seq 2900, line_sha256 b614cd517d67d2baa58a7c65bd87f2f7186822fd32df9998dc0fbc5fa90dfbf7", "https://sillok.risconlabs.com/api/chain", "API 필드 lineSha256", "검사 7/7 통과",
           "4bc114a2", "0f11d3a4", "5/5회 실패", "t = -103.48~-104.55", "ct_scalar_select_safe 최대 |t| 1.2222", "ct_memcmp_safe 최대 |t| x86_64 0.7927·arm64 1.5026", "ct_scalar_select_safe 함수에서", "10/10회 통과",
           "ct_scalar_select_safe 최대 |t| x86_64 1.3411·arm64 2.2073", "ct_memcmp_safe 최대 |t| x86_64 0.7105·arm64 2.5835", "ct_memcmp_safe는 최대 |t| ≤ 2.5835", "측정 구간 CPU steal 증가분 0 tick",
           "모델 파일 10/10(가중치 파일 1개 포함)", "51,342/51,342행", "74b0889d", "TP 56, FP 44, FN 61, TN 39", "정확도 47.50%", "κ -0.0500", "43.95%", "재현율 27.38%", "단독 분류기로는 쓸 수 없다고 판정",
           "33개 중 14개만 통과하고 19개에서 멈췄으며", "90행까지 읽은 뒤 91번째 자료 행에서 실패", "실패한 19개는", "3,361행 전체가 통과", "33/33개(엄격 14개 + pg-copy 19개)", "229,511,178행", "열 개수 오류 0건", "pg-copy로 고쳤습니다",
           "3,200만 모의 연도", "108,141", "216,923", "2.0059배",
           "1차 실행 c7i.4xlarge의 10,001절점 풀이 8.29초", "절대 잔차 ≤ 1e-10 × 규모, 즉 상대 잔차 ≤ 1e-10", "5.99e-13", "2.692e-8 kNm", "111,100 kNm", "MECHANISM_OR_ILL_CONDITIONED",
           ...fem.ko, `최대 상대 잔차는 ${fem.ko.join(", ")}입니다`, ...leo, `${leo.join(", ")}.`,
           "조우 ID 4,000개가 모두 고유하고(분할 간 중복 ID 0건)", "2,023", "3,602개", "R2 감사 지적", "200행 대조 묶음", "영수증의 건수는 실제 실행 결과와 일치합니다"];
      const missing = words.filter((w) => !text.includes(w));
      // Wording the R1 precision audit replaced: rounded-down |t| bounds, "remaining EBS", weight-only hash count, and the inaccurate 33/33 pg-copy claim.
      const imprecise = ["|t| ≤ 1.22", "|t| ≤ 1.34", "|t| ≤ 2.21", "steal time 0", "steal 0)", "남은 EBS", "가중치 해시 10/10", "weight hashes 10/10", "stopped at row 90", "90행에서 실패", "all 33/33 files parse", "33/33개 모두", "0 duplicates across shards",
        "$2.83", "(2.28%)", "$124의 2.28%", "Waves 1 and 2 together cost", "1·2차 실행 비용은"];
      const staleHits = stale.filter((w) => band.includes(w)).concat(imprecise.filter((w) => text.includes(w)));
      check(missing.length === 0 && staleHits.length === 0 && band.includes('<a href="/cases/stage2-cloud-results.json">/cases/stage2-cloud-results.json</a>')
          && head.includes(lang === "en" ? "AWS Seoul run (ap-northeast-2)" : "AWS Seoul 실측(ap-northeast-2)") && !band.includes("riscon-cpp-kernels"),
        `S1-5b ${rel}: Stage 2 band shows the audited AWS Seoul figures and failures, links /cases/stage2-cloud-results.json, and has no stale not-run / awaiting-approval wording` +
          (missing.length || staleHits.length ? ` (missing: ${JSON.stringify(missing)}; stale: ${JSON.stringify(staleHits)})` : ""));
      {
        // Track 02 before/after table: 4 rows in the order v1 -> v2b -> v2a -> v2c, each pairing its own variant with the JSON's
        // population-weighted accuracy, 95% CI and kappa; the rounded page figures for the CBF-QP batch must round from the JSON.
        const h2 = t["02"]?.v2_wave3?.holdout_200_eval || {}, pw1 = ev.population_weighted || {};
        const want = [
          ["v1 · ", pw1.accuracy_percent, pw1.accuracy_ci95_percent, pw1.cohens_kappa],
          ["v2b · ", h2.v2b_3b_instruct?.pop_acc_percent, h2.v2b_3b_instruct?.pop_ci95_percent, h2.v2b_3b_instruct?.pop_kappa],
          ["v2a · ", h2.v2a_structural?.pop_acc_percent, h2.v2a_structural?.pop_ci95_percent, h2.v2a_structural?.pop_kappa],
          ["v2c · ", h2.v2c_hybrid_and?.pop_acc_percent, h2.v2c_hybrid_and?.pop_ci95_percent, h2.v2c_hybrid_and?.pop_kappa],
        ];
        const sep = lang === "en" ? "–" : "~";
        const t02Paired = (tableHtml) => {
          const trs = [...tableHtml.matchAll(/<tr><td[\s\S]*?<\/tr>/g)].map((x) => x[0]);
          return trs.length === 4 && want.every(([tag, acc, ci, kappa], i) => {
            const c = triageCells(trs[i]);
            return c.length === 4 && c[0].startsWith(`<strong>${tag}`) && typeof acc === "number" && Array.isArray(ci)
              && c[1] === `${acc.toFixed(2)}% (${ci[0].toFixed(2)}${sep}${ci[1].toFixed(2)}%)` && c[2] === kappa.toFixed(4);
          });
        };
        const t02 = (band.match(/<table class="dom-table" id="stage2-track02-table">([\s\S]*?)<\/table>/) || ["", ""])[1];
        const t02Mutants = [
          t02.replace(">0.7358<", ">\u0000<").replace(">0.7452<", ">0.7358<").replace(">\u0000<", ">0.7452<"),
          t02.replace("88.13%", "\u0000").replace("87.72%", "88.13%").replace("\u0000", "87.72%"),
          t02.replace("68.39%", "86.39%"),
          t02.replace("<strong>v2b · ", "<strong>\u0000").replace("<strong>v2c · ", "<strong>v2b · ").replace("<strong>\u0000", "<strong>v2c · "),
        ];
        const t02Survivors = t02Mutants.filter((m) => m === t02 || t02Paired(m)).length;
        const cbf = t["06"]?.wave3_robotics_cbf_qp || {};
        const rounded = [`${cbf.wall_seconds?.toFixed(2)}`, `${cbf.max_step_ms?.toFixed(3)} ms`, `+${cbf.min_segment_h_m2?.toFixed(6)} m²`, `${cbf.max_dual_residual?.toExponential(3)}`, `${cbf.max_duality_gap?.toExponential(3)}`,
          `${(t["02"]?.v2_wave3?.pipeline?.consensus_logic + t["02"]?.v2_wave3?.pipeline?.consensus_other).toLocaleString("en-US")}`];
        const afterMain = band.indexOf('id="stage2-wave3"') > band.indexOf('id="deep-audit-table"') && band.indexOf('id="stage2-wave3"') > 0;
        check(t02Paired(t02) && t02Survivors === 0 && afterMain && rounded.every((w) => text.includes(w)) && JSON.stringify(rounded) === JSON.stringify(["2.26", "0.558 ms", "+0.004589 m²", "9.998e-13", "9.999e-13", "38,984"]),
          `S1-5b ${rel}: Wave 3 Track 02 before/after table pairs v1 43.95% (κ -0.0382) -> v2b 68.39% (κ 0.2687) -> v2a 87.72% (κ 0.7358) -> v2c 88.13% [82.19, 94.07] (κ 0.7452) with the JSON per row (${t02Mutants.length - t02Survivors}/${t02Mutants.length} swap/typo mutants caught); CBF-QP figures 2.26 s, 0.558 ms, +0.004589 m², 9.998e-13, 9.999e-13 and the 38,984 consensus rows round from the JSON`);
      }
      // Mutation self-test on the rendered text: a changed residual exponent or two swapped verdict counts must fail the pins.
      const pinsHold = (txt) => words.every((w) => txt.includes(w));
      const swapCounts = (txt, a, b) => {   // "LABEL_A n" and "LABEL_B m" become "LABEL_A m" and "LABEL_B n"
        const cut = (s) => [s.slice(0, s.lastIndexOf(" ")), s.slice(s.lastIndexOf(" ") + 1)];
        const [la, ca] = cut(a), [lb, cb] = cut(b);
        return txt.replace(a, "\u0000").replace(b, `${lb} ${ca}`).replace("\u0000", `${la} ${cb}`);
      };
      const mutants = [
        ...["5.99e-13", "2.42e-13", "6.34e-15", "1.86e-14"].map((r) => text.replace(r, r.replace("e-1", "e-"))),
        swapCounts(text, "CONJUNCTION_ALERT 600", "INVALID_INPUT 400"),
        swapCounts(text, "SCREENED_SAFE 2,023", "OUTSIDE_SCREENING_DOMAIN 377"),
      ];
      const survivors = mutants.filter((m) => m === text || pinsHold(m)).length;
      check(pinsHold(text) && survivors === 0,
        `S1-5b ${rel}: the 4 FEM relative residuals (force/moment/nodal/energy) and the 6 LEO verdict label+count pairs are pinned per item; 2.42e-13 -> 2.42e-3 style exponent changes and CONJUNCTION_ALERT 600 / INVALID_INPUT 400 or SCREENED_SAFE 2,023 / OUTSIDE_SCREENING_DOMAIN 377 count swaps all fail (${mutants.length - survivors}/${mutants.length} mutants caught)`);
    }
  }

  // S1-6 DomainRE v0.10.0: engine, sample, reader page and record page. v0.7.0 and v0.8.0 are kept for the scores they made.
  const dm = JSON.parse(read("domainre/engine/manifest.json"));
  const KEPT_V07 = "df2fce514317ebb7fe6908dc177703547bf137b3411ae6de1a37553a2d11789f";
  const KEPT_V08 = "245f9068f0fda7037e4002f26bd24a544a42cd3b5c5f4a1bdd83d2c33a4fa559";
  check(pinned("domainre/engine/engine.zip", "f87918d372e40032bf2a95b6360b12b8a91abc9bb7a761ac2c7b88e747c1d373", 118066)
      && pinned("domainre/engine/manifest.json", "cd0728385110a4ba95669a58157fca17ca30d021105ac0a27c102619ff117591")
      && dm.files["engine.zip"].sha256 === "f87918d372e40032bf2a95b6360b12b8a91abc9bb7a761ac2c7b88e747c1d373" && dm.engine.flow_by_format?.elf === "0.10.0" && dm.limits.takes.includes("ELF64 AArch64")
      && pinned("domainre/evidence/engine-v070.zip", KEPT_V07, 106735)
      && pinned("domainre/evidence/engine-v080.zip", KEPT_V08, 110821),
    "S1-6 DomainRE v0.10.0: engine.zip (f87918d3…) and manifest.json (cd072838…) pinned; the manifest takes ELF64 AArch64 with flow engine 0.10.0; the v0.7.0 and v0.8.0 engines are kept for their first scores");
  check(pinned("domainre/samples/cjson-aarch64.elf", "e479613f6783b7593589d4b85ac06d44ddbed17120ef0a754546811ddc36060d", 67784)
      && pinned("domainre/samples/cJSON-LICENSE.txt", "a36dda207c36db5818729c54e7ad4e8b0c6fba847491ba64f372c1a2037b6d5c")
      && readFileSync(join(PUB, "domainre/samples/cjson-aarch64.elf")).subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])),
    "S1-6 DomainRE: the MIT cJSON AArch64 ELF sample (67,784 B, e479613f…) and its licence are pinned");
  const sampleJs = read("scripts/domain-sample.js");
  check([...sampleJs.matchAll(/\bfetch\(/g)].length === 1 && !/innerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|XMLHttpRequest|sendBeacon|WebSocket|https?:\/\//.test(sampleJs)
      && sampleJs.includes('input.dispatchEvent(new Event("change"') && sampleJs.includes("observed !== expected"),
    "S1-6 domain-sample.js: one same-site fetch, SHA-256 checked before the file is handed to the page's own file input, writes text only");
  for (const [lang, rel] of [["en", "domainre/index.html"], ["ko", "ko/domainre/index.html"]]) {
    const html = read(rel);
    const strings = block(html, "vd-strings");
    check(html.includes('id="vd-sample"') && html.includes('data-sample="/domainre/samples/cjson-aarch64.elf"') && html.includes('data-sha256="e479613f6783b7593589d4b85ac06d44ddbed17120ef0a754546811ddc36060d"')
        && html.includes('data-bytes="67784"') && html.includes('<script type="module" src="/scripts/domain-sample.js"></script>') && html.includes("ELF64 AArch64")
        && typeof strings?.errors?.["invalid-elf"] === "string" && strings.errors["not-macho"].includes("ELF") && html.includes('href="/domainre/samples/cJSON-LICENSE.txt"'),
      `S1-6 ${rel}: reads Mach-O arm64 and ELF64 AArch64, has the one-click cJSON sample button pinned to its SHA-256 and the invalid-elf message`);
  }
  for (const [lang, rel] of [["en", "domainre/record/index.html"], ["ko", "ko/domainre/record/index.html"]]) {
    const html = read(rel);
    const t9 = textOf9(html);
    check(["0.9963", "0.9941", "0.9967", "0.9955", "Ghidra 12.2", "FunProbe", "angr 10.0.8", "rizin 0.9.1", "objdump", "IDA"].every((w) => t9.includes(w))
        && ["2,014 / 0 / 0 · 1.000", "1,950 / 0 / 0 · 1.000", "6,294", "3/3"].every((w) => t9.includes(w))
        && html.includes('id="vd-elf-holdout-table"') && html.includes('id="vd-elf-holdout-ci"') && html.includes('id="vd-elf-browser-table"'),
      `S1-6 ${rel}: ELF v0.6.0 held-out table (start/bound F1 0.9963/0.9941 and 0.9967/0.9955 against five public tools, IDA Pro not compared) and the Capstone-vs-LLVM table (2,014/2,014, 1,950/1,950, 0 of 6,294 words, Mach-O 3/3)`);
  }
  {
    const rec = JSON.parse(read("domainre/evidence/elf-v06-record.json"));
    const lows = Object.values(rec.holdout.bootstrap).flatMap((cond) => Object.values(cond).flatMap((m) => Object.values(m).filter(Boolean).map((b) => b.ci95_lo)));
    check(rec.holdout.binaries === 112 && lows.length === 18 && lows.every((lo) => lo > 0) && rec.holdout.tools.funprobe.with_eh_frame.ok_bins === 0
        && rec.engine.bundle_zip_sha256 === "01debc38e9f60bcde9deaff1d95911b6dacce3ef3843aae9e0c707d47d292330" && rec.browser_vs_command_line.decoder_text.elf_adapter_differences === 0,
      "S1-6 DomainRE: the evidence file holds 112 held-out programs, 18 intervals all above 0, the FunProbe with_eh_frame crash (0/56 ran) and the v0.6.0 engine.zip it measured");
    // The v0.7.0 record: tied to the kept v0.7.0 bundle, says it is not a held-out score, and names the reader v0.6.0 was not compared with.
    const r7 = JSON.parse(read("domainre/evidence/elf-v07-record.json"));
    const open7 = r7.scores.v06_comparison_programs;
    const start = (reader, cond) => open7[reader][cond].start;
    check(r7.engine.version === "0.7.0" && r7.engine.bundle_zip_sha256 === KEPT_V07 && /Not a held-out result/.test(r7.status) && /left out the simplest reader/.test(r7.correction)
        && start("eh_frame_table", "with_eh_frame").f1 > start("domainre_v06", "with_eh_frame").f1 && start("domainre_v07", "with_eh_frame").f1 > start("eh_frame_table", "with_eh_frame").f1
        && open7.domainre_v07.no_eh_frame.start.f1 === open7.domainre_v06.no_eh_frame.start.f1 && r7.browser_vs_command_line.same_starts === r7.browser_vs_command_line.programs
        && r7.browser_vs_command_line.same_bounds === r7.browser_vs_command_line.programs && r7.browser_vs_command_line.macho.every((m) => m.same_full_report),
      "S1-6 DomainRE v0.7.0: the record is tied to the kept v0.7.0 engine.zip, is marked as not held-out, and keeps the .eh_frame table above v0.6.0 and below v0.7.0");
    for (const rel of ["domainre/record/index.html", "ko/domainre/record/index.html"]) {
      const html = read(rel);
      const part = html.slice(html.indexOf('id="vd-elf-v07"'), html.indexOf('id="vd-elf-holdout"'));
      check(["domainre_v07", "eh_frame_table", "domainre_v06"].every((k) => { const c = start(k, "with_eh_frame"); return part.includes(`${c.tp.toLocaleString("en-US")} / ${c.fp} / ${c.fn}`) && part.includes(c.f1.toFixed(4)); })
          && part.includes("/domainre/evidence/elf-v07-record.json") && part.includes("99.79") && (rel.startsWith("ko/") ? part.includes("홀드아웃 점수가 아닙니다") : part.includes("not a held-out score")),
        `S1-6 ${rel}: the v0.7.0 correction stands above the v0.6.0 table, with the .eh_frame table's own score and the not-held-out notice`);
    }
  }

  // S1-6 external: the first score on the FunProbe benchmark is tied to the installed engine, adds up, and is shown as it was scored.
  {
    const x = JSON.parse(read("domainre/evidence/external-funprobe-v070.json"));
    const c = x.scores.domainre_v07.start;
    const t = x.scores.eh_frame_table.start;
    const f1 = (v) => 200 * v.tp / (2 * v.tp + v.fp + v.fn);
    check(x.engine.bundle_zip_sha256 === KEPT_V07 && x.reproduce.engine === "/domainre/evidence/engine-v070.zip" && c.tp + c.fn === x.benchmark.functions && t.tp + t.fn === x.benchmark.functions && Math.abs(f1(c) - c.f1) < 1e-3 && Math.abs(f1(t) - t.f1) < 1e-3
        && x.errors.missed_linker_stubs + x.errors.missed_real_functions === c.fn && x.errors.wrong_within_4_bytes_of_a_linker_stub + x.errors.wrong_elsewhere === c.fp
        && ["gcc", "clang"].reduce((n, k) => n + x.scores.domainre_v07.by_compiler[k].tp, 0) === c.tp,
      "S1-6 DomainRE external score: tied to the kept v0.7.0 engine.zip, and the counts, F1 and error breakdown add up");
    for (const rel of ["domainre/record/index.html", "ko/domainre/record/index.html"]) {
      const html = read(rel);
      const part = html.slice(html.indexOf('id="vd-elf-external"'), html.indexOf('id="vd-elf-v07"'));
      check([c, t].every((v) => part.includes(`${v.tp.toLocaleString("en-US")} / ${v.fp.toLocaleString("en-US")} / ${v.fn.toLocaleString("en-US")}`) && part.includes(v.f1.toFixed(3)))
          && ["99.79", "99.82", x.benchmark.url, ...Object.values(x.reproduce)].every((w) => part.includes(w)) && Object.values(x.reproduce).every((w) => existsSync(join(PUB, w))),
        `S1-6 ${rel}: shows the external score, the table's score, the paper's numbers and the commands`);
    }
  }

  // S1-6 OracleGT: the second external first score, with the correction of the time limit and the readers that score higher.
  {
    const x = JSON.parse(read("domainre/evidence/external-oraclegt-v070.json"));
    const f1 = (v) => 200 * v.tp / (2 * v.tp + v.fp + v.fn);
    const all = Object.values(x.scores);
    const c = x.scores.domainre_v07.start;
    const early = x.time_limit.correction.first_sum;
    check(x.engine.bundle_zip_sha256 === KEPT_V07 && x.reproduce.engine === "/domainre/evidence/engine-v070.zip" && c.tp + c.fn === x.benchmark.functions && early.tp + early.fn === x.benchmark.functions
        && all.every((r) => Math.abs(f1(r.start) - r.start.f1) < 1e-3 && ["tp", "fp", "fn"].every((k) => r.by_compiler.gcc[k] + r.by_compiler.clang[k] === r.start[k]))
        && x.time_limit.programs_over_the_limit === 18 && x.time_limit.seconds_per_program === 240,
      "S1-6 OracleGT score: tied to the kept v0.7.0 engine.zip, the counts and F1 of all 7 readers add up, and the corrected time limit is recorded");
    for (const rel of ["domainre/record/index.html", "ko/domainre/record/index.html"]) {
      const html = read(rel);
      const part = html.slice(html.indexOf('id="vd-elf-oraclegt"'), html.indexOf('id="vd-elf-v07"'));
      const order = all.slice().sort((a, b) => b.start.f1 - a.start.f1).map((r) => part.indexOf(`${r.start.tp.toLocaleString("en-US")} / ${r.start.fp.toLocaleString("en-US")} / ${r.start.fn.toLocaleString("en-US")}`));
      check(order.every((at, i) => at > 0 && (i === 0 || at > order[i - 1])) && part.includes(early.f1.toFixed(2)) && part.includes("240") && part.includes("300") && part.includes(x.benchmark.url)
          && ["run", "decoder", "score"].every((k) => part.includes(x.reproduce[k]) && existsSync(join(PUB, x.reproduce[k]))),
        `S1-6 ${rel}: shows all 7 readers from the highest score down, the corrected sum and the commands`);
    }
  }

  // S1-6 DomainRE on programs drawn on 2026-12-25: the first score belongs to v0.8.0, v0.10.0 is after improvement, and the counts add up.
  {
    const x = JSON.parse(read("domainre/evidence/newprograms-v0100.json"));
    const f1 = (v) => 200 * v.tp / (2 * v.tp + v.fp + v.fn);
    const sheets = ["debian", "talos", "debian_one_program_of_150_packages", "debian_one_program_of_150_packages_one_hour"].flatMap((k) => Object.values(x[k]));
    const web = x.browser_vs_command_line, late = x.talos_programs_scored_before_the_search_settled;
    // Two decimals, and more where two would turn a score with errors into 100.00.
    const two = (v) => [2, 3, 4, 5, 6].map((n) => v.toFixed(n)).find((t) => v === 100 || Number(t) < 100);
    check(x.engines["0.8.0"].bundle_zip_sha256 === KEPT_V08 && x.engines["0.10.0"].bundle_zip_sha256 === dm.files["engine.zip"].sha256
        && web.own_programs.engine_zip_sha256 === dm.files["engine.zip"].sha256 && web.new_programs.engine_zip_sha256 === dm.files["engine.zip"].sha256
        && /before v0\.8\.0 ran on them/.test(x.status["debian_v0.8.0"]) && /after the errors of both earlier versions on these programs were read/.test(x.status["debian_and_talos_v0.10.0"])
        && sheets.length === 8 && sheets.every((d) => Object.values(d.scores).every((r) => ["start", "end"].every((k) => !r[k]
            || (r[k].tp + r[k].fn === (k === "start" ? d.functions : d.functions_with_a_stated_size) && Math.abs(f1(r[k]) - r[k].f1) < 1e-3))))
        && Object.values(x.reproduce).every((p) => existsSync(join(PUB, p))) && existsSync(join(PUB, x.material.debian.list)),
      "S1-6 DomainRE on new programs: tied to the kept v0.8.0 and the installed v0.10.0 engine.zip, the counts of every reader add up, and the scripts are there");
    for (const rel of ["domainre/record/index.html", "ko/domainre/record/index.html"]) {
      const html = read(rel);
      const part = html.slice(html.indexOf('id="vd-elf-new"'), html.indexOf('id="vd-elf-v08"'));
      check(html.indexOf('id="vd-elf-oraclegt"') < html.indexOf('id="vd-elf-new"') && html.indexOf('id="vd-elf-new"') < html.indexOf('id="vd-elf-v08"')
          && ["debian", "talos"].every((k) => Object.values(x[k]).every((d) => ["v0.8.0", "v0.10.0"].every((v) => ["start", "end"].every((e) => part.includes(`>${two(d.scores[v][e].f1)}<`)))))
          && part.includes(rel.startsWith("ko/") ? "정답을 아는 상태에서 만들었으므로" : "made with these answers known") && part.includes(rel.startsWith("ko/") ? "우리가 직접 정했습니다" : "We drew these programs ourselves")
          && !part.includes(">100.00<") && ["programs_of_z3", "limit_seconds"].every((k) => part.includes(String(late[k]))) && part.includes(String(late["v0.10.0"].unwind_table_removed))
          && part.includes("/domainre/evidence/newprograms-v0100.json"),
        `S1-6 ${rel}: the first scores of v0.8.0 on new programs stand next to v0.10.0 after improvement, no score with errors reads 100.00, and the page says who drew them and how many z3 builds did not settle`);
    }
  }

  // S1-6 DomainRE v0.8.0: scores after improvement stay apart from the first scores, and match the kept engine and their file.
  {
    const x = JSON.parse(read("domainre/evidence/development-v080.json"));
    const [old, now] = ["v0.7.0_first_score", "v0.8.0_after_improvement"];
    const first = { oraclegt: JSON.parse(read("domainre/evidence/external-oraclegt-v070.json")), funprobe: JSON.parse(read("domainre/evidence/external-funprobe-v070.json")) };
    const f1 = (v) => 200 * v.tp / (2 * v.tp + v.fp + v.fn);
    const own = x.own_programs_224.v06_comparison_programs;
    const web = x.browser_vs_command_line;
    check(x.engine.bundle_zip_sha256 === KEPT_V08 && web.engine_zip_sha256 === KEPT_V08 && /after the errors of v0\.7\.0 on these same programs were read/.test(x.status)
        && Object.entries(first).every(([k, v]) => { const [a, b] = [x[k].start[old], x[k].start[now]]; return JSON.stringify(a) === JSON.stringify(v.scores.domainre_v07.start) && b.tp + b.fn === x[k].functions && Math.abs(f1(b) - b.f1) < 1e-3
            && ["tp", "fp", "fn"].every((c) => x[k].by_compiler[now].gcc[c] + x[k].by_compiler[now].clang[c] === b[c]); })
        && web.same_starts === web.programs && web.same_bounds === web.programs && web.macho.every((m) => m.same_full_report),
      "S1-6 DomainRE v0.8.0 after improvement: tied to the kept v0.8.0 engine.zip, the first-score column equals the published first scores, and the counts add up");
    for (const rel of ["domainre/record/index.html", "ko/domainre/record/index.html"]) {
      const html = read(rel);
      const part = html.slice(html.indexOf('id="vd-elf-v08"'), html.indexOf('id="vd-elf-v07"'));
      const n = (v) => v.toLocaleString("en-US");
      check(html.indexOf('id="vd-elf-external"') < html.indexOf('id="vd-elf-v08"') && html.indexOf('id="vd-elf-oraclegt"') < html.indexOf('id="vd-elf-v08"')
          && ["oraclegt", "funprobe"].every((k) => { const b = x[k].start[now]; return part.includes(`${n(b.tp)} / ${n(b.fp)} / ${n(b.fn)}`) && part.includes(b.f1.toFixed(3)) && part.includes(x[k].start[old].f1.toFixed(3)); })
          && ["no_eh_frame", "with_eh_frame"].every((k) => { const b = own.domainre_v08[k].start; return part.includes(`${n(b.tp)} / ${n(b.fp)} / ${n(b.fn)}`); })
          && part.includes(rel.startsWith("ko/") ? "정답을 아는 상태에서 만들었으므로" : "made with the answers known") && part.includes("/domainre/evidence/development-v080.json"),
        `S1-6 ${rel}: the v0.8.0 scores stand below the first scores and say that the answers were known`);
    }
  }

  // S1-6 pqc-inventory: scores after improvement stay apart from the first scores, and both match their files.
  {
    const first = JSON.parse(read("pqc/evidence/external-v060.json"));
    const dev = JSON.parse(read("pqc/evidence/development-v073.json"));
    const rows = [...Object.values(dev.groundtruth_pqc_v0_24), dev.scanoss_suite_c_files, dev.scanoss_suite_a];
    const pairs = [...rows, dev.holdout_a3_retired].flatMap((r) => [r["v0.6.0_first_score"], r["v0.7.3_after_improvement"]]);
    const mine = first.groundtruth_pqc.rows.filter((r) => r.tool === "pqc-inventory");
    const bare = first.groundtruth_pqc.our_output_format.without_the_family_field.python;
    check(pairs.every((v) => Math.abs(2 * v.tp / (2 * v.tp + v.fp + v.fn) - v.f1) < 1e-9) && mine.length === 4
        && mine.every((r) => ["tp", "fp", "fn"].every((k) => dev.groundtruth_pqc_v0_24[r.language]["v0.6.0_first_score"][k] === r[k]))
        && dev.rule.includes("not first scores") && dev.cyclonedx_1_6_schema_errors_on_groundtruth_pqc["v0.7.3"] === 0,
      "S1-6 pqc-inventory v0.7.3: the counts and F1 add up, the first scores are the ones in external-v060.json, and the file says these are not first scores");
    for (const rel of ["pqc/index.html", "ko/pqc/index.html"]) {
      const html = read(rel);
      const at = html.indexOf('id="pqc-development"');
      const part = html.slice(at, html.indexOf('id="pqc-gate"'));
      check(at > html.indexOf('id="pqc-external-recompute"') && part.length > 0
          && rows.every((r) => part.includes(r["v0.6.0_first_score"].f1.toFixed(4)) && part.includes(r["v0.7.3_after_improvement"].f1.toFixed(4)))
          && part.includes(dev.holdout_a3_retired["v0.7.3_after_improvement"].f1.toFixed(3)) && part.includes(rel.startsWith("ko/") ? "개선 뒤 점수" : "after improvement")
          && part.includes(dev.engine.commit) && html.slice(0, at).includes(bare.f1.toFixed(4)),
        `S1-6 ${rel}: shows the scores after improvement below the first scores, the test that went down, and how our output files were reshaped`);
    }
  }

  // S1-7 leaks: no internal Sillok receipt numbers, local paths or handoff paths in ANY textual file under public/.
  // The only exceptions are the two sealed v5.0.0 Phase 19 files, which are grandfathered bit-for-bit by SHA-256
  // (they are covered by the v5 assurance manifest and must not be rewritten). Future bundles use the public
  // Sillok reference format {seq, line_sha256, chain_url} instead of a receipt number.
  {
    const S17_GRANDFATHER = {
      "audit/phase19/transparency-anchors.json": "cdfa808f8b7f030959c3174a713d4c9557821b0ab204b3c78c4985e034ff04ca",
      "audit/phase19-supply-chain-tee-report.json": "561b9be6c119afd8970cc3291a4b1a567b365b1e8a2f430655e6420b83c84879",
    };
    const S17_V5_MANIFEST = ["audit/v5-assurance-manifest.json", "aa5fd38a320dcd314dbfd133c4c15d3b772b155a06d33ad2d37b0a4814068717"];
    const S17_LEAK = /S-\d{8}-\d{4,}|\/Users\/|\/Volumes\/|handoff\//;
    // Binary files are skipped by extension OR by a NUL byte; every other file under public/ is scanned as UTF-8.
    const S17_BINARY_EXT = /\.(woff2|woff|ttf|otf|eot|png|jpe?g|gif|ico|webp|avif|wasm|zip|gz|tgz|tar|bz2|xz|zst|br|dylib|so|dll|exe|pdf|bin|elf|o|a)$/i;
    const files = [];
    const walk9 = (dir) => { for (const name of readdirSync(dir)) { const full = join(dir, name); if (statSync(full).isDirectory()) walk9(full); else files.push(full); } };
    walk9(PUB);
    const relOf = (f) => f.slice(PUB.length + 1).split("\\").join("/");
    // Only the two vendored runtime trees are excluded, by anchored relative prefix (a rename elsewhere cannot hide a file).
    const vendored = (rel) => rel.startsWith("domainre/engine/pyodide/") || rel.startsWith("domainre/engine/capstone/");
    const textual = [];
    let binarySkipped = 0;
    for (const f of files) {
      const rel = relOf(f);
      if (vendored(rel)) continue;
      if (S17_BINARY_EXT.test(rel)) { binarySkipped += 1; continue; }
      const buf = readFileSync(f);
      if (buf.includes(0)) { binarySkipped += 1; continue; }
      textual.push({ f, rel, text: buf.toString("utf8") });
    }
    const scope = textual.filter((t) => !Object.hasOwn(S17_GRANDFATHER, t.rel));
    const hits = scope.filter((t) => S17_LEAK.test(t.text)).map((t) => t.rel);
    const S17_COVERS = ["html", "cases/", "domainre/", "scripts/", "data/", "audit/", "verify/", "styles/", "_headers"];
    const missing = S17_COVERS.filter((p) => !scope.some((t) => (p === "html" ? t.rel.endsWith(".html") : p === "_headers" ? t.rel === "_headers" : t.rel.startsWith(p))));
    check(scope.length >= 190 && scope.length === textual.length - Object.keys(S17_GRANDFATHER).length && missing.length === 0 && hits.length === 0,
      `S1-7 leaks (full public/): 0 Sillok receipt numbers (S-YYYYMMDD-NNNN), /Users/, /Volumes/ or handoff/ paths across all ${scope.length} non-binary UTF-8 files in public/ (any extension, incl. every page, /cases/, /domainre/, /scripts/, /data/, /audit/, /verify/, /styles/ and _headers), ${binarySkipped} binary files skipped, only domainre/engine/pyodide/ and domainre/engine/capstone/ excluded, ${Object.keys(S17_GRANDFATHER).length} sealed v5.0.0 files grandfathered${missing.length ? ` (coverage missing: ${missing.join(", ")})` : ""}${hits.length ? ` (found in ${hits.join(", ")})` : ""}`);
    const pinProblems = [];
    for (const [rel, want] of Object.entries(S17_GRANDFATHER)) {
      const full = join(PUB, rel);
      if (!existsSync(full)) { pinProblems.push(`${rel} missing`); continue; }
      const buf = readFileSync(full);
      const text = buf.toString("utf8");
      if (sha256(buf) !== want) pinProblems.push(`${rel} sha256 drift`);
      if (/\/Users\/|\/Volumes\/|handoff\//.test(text)) pinProblems.push(`${rel} has a local or handoff path`);
      const receipts = text.match(/S-\d{8}-\d{4,}/g) || [];
      if (!(receipts.length === 1 && receipts[0] === "S-20261126-0567")) pinProblems.push(`${rel} receipt matches ${JSON.stringify(receipts)}`);
    }
    {
      const full = join(PUB, S17_V5_MANIFEST[0]);
      if (!existsSync(full) || sha256(readFileSync(full)) !== S17_V5_MANIFEST[1]) pinProblems.push(`${S17_V5_MANIFEST[0]} sha256 drift`);
    }
    check(pinProblems.length === 0,
      `S1-7 sealed v5.0.0 grandfather pin: exactly 2 Phase 19 files (transparency-anchors.json cdfa808f…, phase19-supply-chain-tee-report.json 561b9be6…) are byte-identical, hold 0 local/handoff paths and exactly one legacy receipt ["S-20261126-0567"]; v5-assurance-manifest.json is aa5fd38a…${pinProblems.length ? ` (${pinProblems.join("; ")})` : ""}`);
  }

  // S1-8 Korean font subset: the new scripts that print Korean.
  for (const rel of ["scripts/cases-receipt-verifier.js", "scripts/domain-sample.js"]) {
    const missing = [...new Set(read(rel).match(/[가-힣]/g) || [])].filter((ch) => !subset9.has(ch));
    check(missing.length === 0, `S1-8 ${rel}: every Hangul syllable is in the Korean font subset${missing.length ? ` (missing ${missing.join("")})` : ""}`);
  }
  check(sha256(readFileSync(join(PUB, "scripts/wstiger-pit-gatekeeper-lab.js"))) === "91d14bbcff1aa9a63f83af9eff929c23cbe9f4fc310075569de8364fec3f420c",
    "S1-8 wstiger-pit-gatekeeper-lab.js is byte-for-byte unchanged (91d14bbc…)");

  // S1-9 approved external cohort governance (6 approved: OASIS-3, ADNI, PhysioNet, TUH EEG, EPAD, NACC;
  // 3 pending: CPAD, Vivli, NSRR): public Sillok anchors, verbatim DUA attributions, wallet non-use boundary,
  // kept HOLD/MISS verdicts, and zero forbidden endorsement wording.
  {
    const cg = JSON.parse(read("cases/cohort-governance.json"));
    const seqs = (cg.sillok_anchors || []).map((a) => a.seq);
    const has4Anchors = JSON.stringify(seqs) === JSON.stringify([3878, 3881, 3884, 3697])
      && cg.sillok_anchors.every((a) => /^[0-9a-f]{64}$/.test(a.line_sha256) && /^[0-9a-f]{64}$/.test(a.artifact_sha256) && a.chain_url === "https://sillok.risconlabs.com/api/chain");
    const extraSeqs = (cg.additional_cohort_anchors || []).map((a) => a.seq);
    const has7Extra = JSON.stringify(extraSeqs) === JSON.stringify([4066, 4071, 4261, 4375, 4491, 4494, 4509])
      && cg.additional_cohort_anchors.every((a) => /^[0-9a-f]{64}$/.test(a.line_sha256) && a.chain_url === "https://sillok.risconlabs.com/api/chain");
    const cohortNames = (cg.cohorts || []).map((c) => c.name || "").join(" | ");
    const pendingNames = (cg.pending_review_cohorts || []).map((p) => p.name || "").join(" | ");
    const gov = cg.governance_ledger || {};
    const wb = cg.wallet_gate_boundary || {};
    check(
      cg.schema === "vericull.cohort-governance.v1" && has4Anchors && has7Extra
        && (cg.cohorts || []).length === 6
        && ["OASIS-3", "ADNI", "PhysioNet", "TUH EEG", "EPAD", "NACC"].every((tok) => cohortNames.includes(tok))
        && ["CPAD", "Vivli", "NSRR"].every((tok) => pendingNames.includes(tok))
        && gov.redistribution_prohibited === true && gov.public_ai_input_prohibited === true
        && gov.commercial_model_weights_allowed === false && gov.raw_multi_tb_imaging_bulk_downloaded === false
        && wb.bio_dna_vein_used === false && wb.neural_bci_used === false,
      "S1-9 cohort-governance.json: schema v1, 6 approved cohorts, 3 pending reviews (CPAD/Vivli/NSRR), 11 public Sillok seq+line_sha256 anchors, DUA flags pinned, and bio_dna_vein/neural_bci non-use recorded"
    );
    const FORBIDDEN_COHORT = /인증|제휴|파트너|공식\s*협력|ADNI가\s*검증|ADNI[·,\s]+OASIS-3로\s*검증|의료\s*등급|생체\s*인증/i;
    for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
      const html = read(rel);
      const band = (html.match(/<section class="dom-band" id="cohort-governance"[\s\S]*?<\/section>/) || ["", ""])[0];
      const gal = (html.match(/<article class="case-card" id="case-galenos">([\s\S]*?)<\/article>/) || ["", ""])[1];
      const bandText = textOf9(band);
      const galText = textOf9(gal);
      const requiredTokens = [
        "40/40", "69,722,117", "1,378", "273", "1,105", "0.7228", "0.4678", "HOLD",
        "75/75", "712,748,509", "5,207", "1,573", "3,634", "0.754174", "0.761361", "MISS",
        "PhysioNet", "129/129", "1,601,076", "TUH EEG", "EPAD LCS", "NACC", "ng00067.v20",
        "CPAD", "Vivli", "NSRR", "NCT02804789", "10.34688/epadlcs_v.imi_20.10.30", "Obeid",
        "bio_dna_vein", "neural_bci", "/cases/cohort-governance.json", "sillok.risconlabs.com/api/chain",
        "P30 AG066444", "https://doi.org/10.1101/2019.12.13.19014902",
        "U19AG024904", "download date: 2026-12-09", "did not participate in the analysis or writing",
        ...cg.sillok_anchors.map((a) => a.line_sha256),
        ...cg.additional_cohort_anchors.map((a) => a.line_sha256),
      ];
      check(
        band.length > 0 && requiredTokens.every((tok) => band.includes(tok))
          && !FORBIDDEN_COHORT.test(bandText) && !FORBIDDEN_COHORT.test(galText),
        `S1-9 ${rel}: approved cohort governance band renders 6 approved cohorts + CPAD/Vivli/NSRR pending reviews, 11 public Sillok line_sha256 hashes, verbatim DUA attributions, wallet gate non-use, and 0 forbidden endorsement terms`
      );
    }
  }

  // S1-10 Two-tier cryptographic vaults, Vericull public SOTA & near-SOTA ledger, published CVE advisory,
  // and concise SOTA + CVE summary on /about/ and /ko/about/.
  {
    const sr = JSON.parse(read("cases/vericull-sota-record.json"));
    const vaultsOk = (sr.vaults || []).length === 2
      && sr.vaults[0].spec_id === "SILLOK-PQC-CIPHER-V1"
      && sr.vaults[1].spec_id === "SILLOK-BEYONDPQC-V1";
    const sotaOk = (sr.sota_achieved || []).length === 6
      && sr.sota_achieved.every((a) => Number.isInteger(a.sillok_seq) && /^[0-9a-f]{64}$/.test(a.line_sha256));
    const nearOk = (sr.near_sota || []).length === 4
      && sr.near_sota.every((a) => Number.isInteger(a.sillok_seq) && /^[0-9a-f]{64}$/.test(a.line_sha256));
    const cve = (sr.cve_advisories || []).find((c) => c.cve_id === "CVE-2026-151186");
    const cveOk = Boolean(cve && cve.cna === "VulnCheck" && cve.ghsa_id === "GHSA-989p-hfjf-q97q"
      && String(cve.package || "").startsWith("doobidoo/mcp-memory-service") && cve.patched === "12.11.0"
      && /^[0-9a-f]{64}$/.test(cve.line_sha256));
    check(
      sr.schema === "vericull.public-achievements.v1" && vaultsOk && sotaOk && nearOk && cveOk,
      "S1-10 vericull-sota-record.json: schema v1, 2 vaults (Tier 1 PQC / Tier 2 Beyond-PQC), 6 SOTA + 4 near-SOTA with 64-hex Sillok hashes, and CVE-2026-151186 (VulnCheck)"
    );
    const FORBIDDEN_VAULT = /인증|제휴|파트너|공식\s*협력|ADNI가\s*검증|ADNI[·,\s]+OASIS-3로\s*검증|의료\s*등급|생체\s*인증/i;
    for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
      const html = read(rel);
      const vaultBand = (html.match(/<section class="dom-band" id="pqc-vaults"[\s\S]*?<\/section>/) || ["", ""])[0];
      const sotaBand = (html.match(/<section class="dom-band" id="vericull-sota-record"[\s\S]*?<\/section>/) || ["", ""])[0];
      const cveBand = (html.match(/<section class="dom-band" id="cve-advisories"[\s\S]*?<\/section>/) || ["", ""])[0];
      const vaultTokens = [
        "SILLOK-PQC-CIPHER-V1", "SILLOK-BEYONDPQC-V1", "ML-KEM-768", "SLH-DSA-SHAKE-192s",
        "SILLOK-SHARD-V2", "834,112 gas", "bio.sillok.risconlabs.com", "neural.sillok.risconlabs.com",
        "Write=0", "/cases/vericull-sota-record.json",
      ];
      const sotaTokens = [
        ...sr.sota_achieved.map((a) => a.line_sha256),
        ...sr.near_sota.map((a) => a.line_sha256),
        "/cases/vericull-sota-record.json", "sillok.risconlabs.com/api/chain",
      ];
      const cveTokens = [
        "CVE-2026-151186", "VulnCheck", "GHSA-989p-hfjf-q97q", "doobidoo/mcp-memory-service",
        "12.11.0", "RISCON Labs (RISCON-Labs)", "Issue #2235", cve.line_sha256.slice(0, 16),
      ];
      check(
        vaultBand.length > 0 && vaultTokens.every((t) => vaultBand.includes(t)) && !FORBIDDEN_VAULT.test(textOf9(vaultBand)),
        `S1-10 ${rel}: #pqc-vaults renders Tier 1 PQC + Tier 2 Beyond-PQC vault specs, real metrics, boundaries, and 0 forbidden terms`
      );
      check(
        sotaBand.length > 0 && sotaTokens.every((t) => sotaBand.includes(t)),
        `S1-10 ${rel}: #vericull-sota-record renders all 10 SOTA/near-SOTA Sillok line_sha256 anchors and JSON link`
      );
      check(
        cveBand.length > 0 && cveTokens.every((t) => cveBand.includes(t)),
        `S1-10 ${rel}: #cve-advisories renders CVE-2026-151186, VulnCheck CNA, GHSA-989p-hfjf-q97q, patch 12.11.0, and Sillok hash`
      );
    }
    for (const [lang, rel] of [["en", "about/index.html"], ["ko", "ko/about/index.html"]]) {
      const html = read(rel);
      const aboutSota = (html.match(/<article[^>]*id="sec-sota"[\s\S]*?<\/article>/) || ["", ""])[0];
      const expectedHref = lang === "ko" ? "/ko/cases/#vericull-sota-record" : "/cases/#vericull-sota-record";
      const aboutTokens = [
        "DomainRE", "PQC Inventory", "Dafny", "Sillok", "Core 21 Rev 3", "Core 22 AAD", expectedHref,
      ];
      check(
        aboutSota.length > 0 && aboutTokens.every((t) => aboutSota.includes(t)),
        `S1-10 ${rel}: #sec-sota renders concise 6 SOTA achievements and link to ${expectedHref}`
      );
      // The CVE has had its own section since 2026-12-15: a credited disclosure is not a benchmark score.
      const aboutCve = (html.match(/<article[^>]*id="disclosures"[\s\S]*?<\/article>/) || ["", ""])[0];
      const cveHref = lang === "ko" ? "/ko/cases/#cve-advisories" : "/cases/#cve-advisories";
      check(
        ["CVE-2026-151186", "VulnCheck", "GHSA-989p-hfjf-q97q", "v12.11.0", cveHref].every((t) => aboutCve.includes(t)) && !aboutSota.includes("CVE-"),
        `S1-10 ${rel}: #disclosures renders CVE-2026-151186, VulnCheck, the GHSA, the fixed version and link to ${cveHref}, apart from the benchmarks`
      );
    }
  }
}


// S2 Disclosure policy, disclosure ledger and the CSAF 2.0 advisory. Every figure is read from
// public/security/ledger.json; undisclosed reports may appear there as counts only.
{
  const ORIGIN = "https://vericull.risconlabs.com";
  const plain = (html) => html.replace(/<script\b[\s\S]*?<\/script>/g, " ").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/\s+/g, " ");
  const ledger = JSON.parse(read("security/ledger.json"));
  const triage = JSON.parse(read("cases/external-triage.json"));
  const c = ledger.counts;
  const outcomes = ["accepted", "bug_not_vulnerability", "duplicate", "rejected", "waiting"];
  const hidden = ledger.undisclosed;
  const named = (key) => ledger.advisories.filter((a) => a.outcome === key).length;
  check(
    ledger.schema === "vericull.disclosure-ledger.v1" && /^\d+\.\d+\.\d+$/.test(ledger.version) && /^\d{4}-\d{2}-\d{2}$/.test(ledger.as_of)
      && JSON.stringify(Object.keys(c)) === JSON.stringify(["sent", ...outcomes]) && Object.values(c).every((n) => Number.isInteger(n) && n >= 0)
      && c.sent === outcomes.reduce((sum, key) => sum + c[key], 0) && c.sent === hidden.total + ledger.advisories.length
      && outcomes.every((key) => c[key] === named(key) + (hidden[key] || 0)) && ledger.cve_published === ledger.advisories.filter((a) => a.cve_id).length,
    `S2-1 ledger.json: ${c.sent} reports sent equal ${outcomes.map((key) => `${c[key]} ${key}`).join(" + ")}, and ${ledger.cve_published} published CVE`
  );
  check(
    JSON.stringify(Object.keys(hidden).sort()) === JSON.stringify(["duplicate", "note", "total", "waiting"]) && !/\d/.test(hidden.note),
    "S2-1 ledger.json: undisclosed reports are counts and one fixed note, with no recipient, product, bug class or date"
  );
  check(
    ledger.public_issue_triage.sealed === triage.entries.length && ledger.public_issue_triage.graded === triage.resolved_count && ledger.public_issue_triage.included_in_counts === false,
    `S2-1 ledger.json: public issue triage matches external-triage.json (${triage.entries.length} sealed, ${triage.resolved_count} graded) and is outside the report counts`
  );
  const record = JSON.parse(read("cases/vericull-sota-record.json")).cve_advisories;
  check(
    ledger.advisories.every((a) => record.some((r) => r.cve_id === a.cve_id && r.ghsa_id === a.ghsa_id && r.patched === a.fixed_in && r.affected === a.affected
      && r.published_utc === a.timeline_utc.cve_published && r.cna === a.cna && r.credit === a.reporter && r.cve_url === a.links.cve && r.ghsa_url === a.links.advisory)),
    "S2-1 ledger.json: each advisory agrees with the CVE record on /cases/ (IDs, versions, date, CNA, credit and links)"
  );
  for (const [lang, prefix] of [["en", ""], ["ko", "ko/"]]) {
    const html = read(`${prefix}security/ledger/index.html`);
    const rows = Object.fromEntries([...html.matchAll(/<tr data-outcome="([a-z_]+)">[\s\S]*?<td class="num"[^>]*>(\d+)<\/td>/g)].map((m) => [m[1], Number(m[2])]));
    const text = plain(html);
    check(
      JSON.stringify(rows) === JSON.stringify(c) && html.includes('href="/security/ledger.json"') && text.includes(ledger.as_of)
        && ledger.advisories.every((a) => [a.cve_id, a.ghsa_id, a.fixed_in].every((token) => text.includes(token)) && [a.links.cve, a.links.advisory].every((href) => html.includes(`href="${href}"`)))
        && text.includes(lang === "ko" ? "결정을 기다리는 제보는 인정된 취약점이 아닙니다." : "A report that is waiting for a decision is not an accepted vulnerability."),
      `S2-2 /${prefix}security/ledger/: prints the ${c.sent} reports by outcome from ledger.json, the published advisory, and that a waiting report is not an accepted vulnerability`
    );
    const policy = read(`${prefix}security/disclosure/index.html`);
    const policyText = plain(policy);
    const must = lang === "ko"
      ? ["영업일 기준 5일", "영업일 기준 15일", "목표이며 보장은 아닙니다", "제보일부터 90일 뒤이며", "포상금 제도는 없습니다", "법적 조치를 하지 않으며", "수정판이 나오기 전에는 재현 코드를 공개하지 않습니다"]
      : ["within 5 business days", "within 15 business days", "They are targets, not guarantees.", "90 days after the report, or when the fix ships", "There is no bounty program.", "We will not start legal action", "We never post the reproducer publicly before a fix is released."];
    check(
      ["report", "process", "safe-harbor", "outbound", "timing", "records"].every((id) => policy.includes(`<article class="docs-section" id="${id}"`) && policy.includes(`<a href="#${id}">`))
        && policy.includes('href="mailto:security@risconlabs.com"') && policy.includes('href="mailto:hello@risconlabs.com"') && must.every((token) => policyText.includes(token)),
      `S2-3 /${prefix}security/disclosure/: covers reporting to us, response targets, safe harbor, outbound reports and publication timing`
    );
    check(
      ["disclosure", "ledger"].every((slug) => read(`${prefix}security/index.html`).split("<main")[1].split("</main>")[0].includes(`href="/${prefix}security/${slug}/"`)
        && read(`${prefix}index.html`).split(`href="/${prefix}security/${slug}/"`).length === 3),
      `S2-4 /${prefix}security/ links both pages in its body, and the home page menu and footer link them`
    );
  }
  // CSAF 2.0: the schema rules and the mandatory tests (section 6.1) that apply to this document.
  const meta = JSON.parse(read(".well-known/csaf/provider-metadata.json"));
  const index = read("security/csaf/index.txt").trim().split("\n");
  const csafProblems = [];
  for (const rel of index) {
    const doc = JSON.parse(read(`security/csaf/${rel}`));
    const need = (ok2, what) => { if (!ok2) csafProblems.push(`${rel}: ${what}`); };
    const { document: d, product_tree: tree, vulnerabilities: vulns } = doc;
    const track = d.tracking;
    const stamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
    need(rel === `${track.initial_release_date.slice(0, 4)}/${track.id.toLowerCase().replace(/[^+\-a-z0-9]+/g, "_")}.json`, "file name follows section 5.1 and the year folder");
    need(d.category === "csaf_security_advisory" && d.csaf_version === "2.0" && d.title && d.distribution.tlp.label === "WHITE", "document header");
    need(["coordinator", "discoverer", "other", "translator", "user", "vendor"].includes(d.publisher.category) && d.publisher.category === "discoverer" && d.publisher.name === "RISCON Labs" && d.publisher.namespace === ORIGIN, "publisher is the discoverer");
    need(d.references.some((r) => r.category === "self" && r.url === `${ORIGIN}/security/csaf/${rel}`) && d.references.every((r) => r.summary && /^https:/.test(r.url)), "canonical self reference");
    const revisions = track.revision_history;
    need(track.status === "final" && /^[1-9]\d*$/.test(track.version) && revisions.every((r, i) => r.number === String(i + 1) && r.summary && stamp.test(r.date) && (i === 0 || r.date >= revisions[i - 1].date))
      && revisions.at(-1).number === track.version && revisions.at(-1).date === track.current_release_date && revisions[0].date === track.initial_release_date, "tracking and revision history (6.1.14 to 6.1.22)");
    const defined = [];
    const visit = (branch) => { if (branch.product) defined.push(branch.product.product_id); (branch.branches || []).forEach(visit); };
    tree.branches.forEach(visit);
    need(defined.length > 0 && new Set(defined).size === defined.length, "product IDs are defined once (6.1.2)");
    for (const v of vulns) {
      const groups = Object.values(v.product_status);
      const used = [...groups.flat(), ...v.scores.flatMap((s) => s.products), ...v.remediations.flatMap((r) => r.product_ids)];
      need(used.every((id) => defined.includes(id)), "every product ID used is defined (6.1.1)");
      need(new Set(groups.flat()).size === groups.flat().length, "no product has two statuses (6.1.6)");
      need(v.notes.length > 0 && v.notes.every((n) => n.category && n.text), "vulnerability notes (6.1.27.5)");
      const a = ledger.advisories.find((entry) => entry.cve_id === v.cve);
      need(a && a.links.csaf === `${ORIGIN}/security/csaf/${rel}` && v.ids.some((i) => i.text === a.ghsa_id) && v.cwe.id === a.weakness && v.remediations.some((r) => r.category === "vendor_fix" && r.date === a.timeline_utc.fix_released && r.url === a.links.release), "agrees with ledger.json");
      need(a && v.scores.every(({ cvss_v3: s }) => s.version === "3.1" && s.vectorString === a.cvss_v3_1.vector && s.baseScore === a.cvss_v3_1.score && s.baseSeverity === a.cvss_v3_1.severity), "CVSS agrees with ledger.json");
    }
  }
  const changes = read("security/csaf/changes.csv").trim().split("\n");
  check(
    csafProblems.length === 0 && JSON.stringify(changes) === JSON.stringify(index.map((rel) => `"${rel}","${JSON.parse(read(`security/csaf/${rel}`)).document.tracking.current_release_date}"`)),
    `S2-5 CSAF 2.0: ${index.length} advisory passes the schema and section 6.1 rules checked here, names RISCON Labs as discoverer, and matches ledger.json, index.txt and changes.csv${csafProblems.length ? ` (${csafProblems.join("; ")})` : ""}`
  );
  check(
    meta.canonical_url === `${ORIGIN}/.well-known/csaf/provider-metadata.json` && meta.metadata_version === "2.0" && meta.role === "csaf_publisher" && !("public_openpgp_keys" in meta)
      && meta.publisher.category === "discoverer" && meta.publisher.namespace === ORIGIN && typeof meta.list_on_CSAF_aggregators === "boolean" && typeof meta.mirror_on_CSAF_aggregators === "boolean"
      && !Number.isNaN(Date.parse(meta.last_updated)) && meta.distributions.every((x) => x.directory_url === `${ORIGIN}/security/csaf/`),
    "S2-5 CSAF provider-metadata.json: role csaf_publisher (not provider or trusted provider), same publisher as the advisory"
  );
}


for (const line of ok) console.log("ok   ", line);
for (const line of problems) console.log("FAIL ", line);
console.log(problems.length ? `\n${problems.length} problem(s). Do not deploy.` : `\nAll ${ok.length} checks pass.`);
process.exit(problems.length ? 1 : 0);
