// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.js";

const site = "https://vericull.risconlabs.com";
const origin = "https://ntsb.example.test";
const evidence = "/api/ntsb/evidence";
const health = "/api/ntsb/forensics/health";
const investigate = "/api/ntsb/forensics/investigate";
const authorization = "Bearer synthetic-operator-key-for-vericull-test";
const raw = Uint8Array.of(0xef, 0xbb, 0xbf, 0x61, 0x0d, 0x0a);

function request(path, init, env = { VERICULL_NTSB_ORIGIN: origin }) {
  return worker.fetch(new Request(site + path, init), env);
}

test("missing or empty VERICULL_NTSB_ORIGIN fails closed with 503 and zero upstream fetches", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => { throw new Error("unexpected upstream request"); });
  for (const env of [{}, { VERICULL_NTSB_ORIGIN: "" }, { VERICULL_NTSB_ORIGIN: "   " }]) {
    const res = await worker.fetch(
      new Request(site + evidence, { method: "POST", body: raw, headers: { authorization, "content-type": "application/octet-stream", "x-evidence-metadata": "meta" } }),
      env
    );
    assert.equal(res.status, 503);
    assert.deepEqual(await res.json(), { ok: false, error: { code: "ENGINE_UNAVAILABLE" } });
  }
  assert.equal(fetch.mock.callCount(), 0);
});

test("public forensic requests forward only the documented path and JSON accept header", async (t) => {
  t.mock.method(globalThis, "fetch", async (target, init) => {
    assert.equal(String(target), origin + "/api/forensics/health");
    assert.equal(init.method, "GET");
    assert.equal(init.redirect, "manual");
    assert.equal(init.cache, "no-store");
    assert.deepEqual([...init.headers], [["accept", "application/json"]]);
    return Response.json({ ok: true, engine: "synthetic" }, { headers: { "set-cookie": "synthetic=1" } });
  });
  const response = await request(health, { headers: { authorization, cookie: "browser=1", origin: site } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("set-cookie"), null);
  assert.equal(response.headers.get("cache-control"), "private, no-store");
  assert.equal(response.headers.get("strict-transport-security"), "max-age=31536000");
  assert.equal((await response.json()).engine, "synthetic");
});

test("evidence uploads retain the original bytes and explicit operator metadata", async (t) => {
  t.mock.method(globalThis, "fetch", async (target, init) => {
    assert.equal(String(target), origin + "/api/evidence");
    assert.equal(init.method, "POST");
    assert.equal(init.headers.get("authorization"), authorization);
    assert.equal(init.headers.get("content-type"), "application/octet-stream");
    assert.equal(init.headers.get("x-evidence-metadata"), "synthetic-metadata");
    assert.equal(init.headers.get("cookie"), null);
    assert.deepEqual(init.body, raw);
    return Response.json({ ok: true, data: { manifest: { id: "synthetic" } } }, { status: 201 });
  });
  const response = await request(evidence, {
    method: "POST", body: raw,
    headers: { authorization, "content-type": "application/octet-stream", "x-evidence-metadata": "synthetic-metadata", cookie: "browser=1" },
  });
  assert.equal(response.status, 201);
  assert.equal((await response.json()).data.manifest.id, "synthetic");
});

test("evidence original downloads keep attachment bytes and suppress cross-origin and cookie headers", async (t) => {
  const query = "?id=ad3108d2-37d8-4874-8e43-213b871b4342&view=original";
  t.mock.method(globalThis, "fetch", async (target, init) => {
    assert.equal(String(target), origin + "/api/evidence" + query);
    assert.equal(init.headers.get("authorization"), authorization);
    return new Response(raw, { headers: {
      "content-type": "application/octet-stream", "content-disposition": 'attachment; filename="test.bin"',
      "access-control-allow-origin": "*", "set-cookie": "synthetic=1",
    } });
  });
  const response = await request(evidence + query, { headers: { authorization } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("content-disposition"), 'attachment; filename="test.bin"');
  assert.equal(response.headers.get("access-control-allow-origin"), null);
  assert.equal(response.headers.get("set-cookie"), null);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), raw);
});

test("unknown paths, disallowed methods, missing authorization, and excess bodies stay at the edge", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => { throw new Error("unexpected upstream request"); });
  assert.equal((await request("/api/ntsb/unrecognized")).status, 404);
  assert.equal((await request(evidence)).status, 401);
  const method = await request(evidence, { method: "PUT", headers: { authorization } });
  assert.equal(method.status, 405);
  assert.equal(method.headers.get("allow"), "GET, POST");
  assert.equal((await request(investigate, {
    method: "POST", body: new Uint8Array(64 * 1024 + 1), headers: { "content-type": "application/json" },
  })).status, 413);
  const oversized = await request(evidence, {
    method: "POST", body: raw, headers: {
      authorization, "content-length": String(4 * 1024 * 1024 + 1),
      "content-type": "application/octet-stream", "x-evidence-metadata": "synthetic-metadata",
    },
  });
  assert.equal(oversized.status, 413);
  assert.equal(fetch.mock.callCount(), 0);
});

test("invalid evidence headers are rejected before reading the upload body", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => { throw new Error("unexpected upstream request"); });
  const validHeaders = { authorization, "content-type": "application/octet-stream", "x-evidence-metadata": "synthetic-metadata" };
  for (const [headers, status] of [
    [{ ...validHeaders, authorization: "Basic unsupported" }, 401],
    [{ ...validHeaders, "content-type": "text/plain" }, 415],
    [{ ...validHeaders, "x-evidence-metadata": "x".repeat(8193) }, 400],
  ]) {
    const upload = new Request(site + evidence, { method: "POST", body: raw, headers });
    assert.equal((await worker.fetch(upload, { VERICULL_NTSB_ORIGIN: origin })).status, status);
    assert.equal(upload.bodyUsed, false);
  }
  assert.equal(fetch.mock.callCount(), 0);
});

test("upstream redirects and HTML are returned as sanitized JSON errors", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.redirect("https://example.com", 302));
  const redirected = await request(evidence, { headers: { authorization } });
  assert.equal(redirected.status, 502);
  assert.equal(redirected.headers.get("location"), null);
  assert.equal(redirected.headers.get("strict-transport-security"), "max-age=31536000");
  assert.equal(fetch.mock.callCount(), 1);
  fetch.mock.mockImplementation(async () => new Response("<html></html>", { headers: { "content-type": "text/html" } }));
  const html = await request(health);
  assert.equal(html.status, 502);
  assert.deepEqual(await html.json(), { ok: false, error: { code: "ENGINE_UNAVAILABLE" } });
});

// The static reading copy inside <div id="root">: what a reader without JavaScript gets from /ntsb/.

const publicDir = new URL("../public/", import.meta.url);
const readPublic = (path) => readFileSync(new URL(path, publicDir), "utf8");
const escapeHtml = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;");
const rootOf = (html) => {
  const body = html.match(/<body>([\s\S]*)<\/body>/)[1].trim();
  const root = body.match(/^<div id="root">([\s\S]*)<\/div>$/);
  assert.ok(root, "<body> holds the root element and nothing else");
  return root[1];
};
const runBuilder = (code) => execFileSync("python3", ["-B", "-c", `import sys\nsys.path.insert(0, "tools")\nimport build_ntsb\n${code}`], {
  cwd: fileURLToPath(new URL("../", import.meta.url)), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
});

test("the NTSB pages carry a static reading copy inside #root that needs no script", () => {
  const record = JSON.parse(readPublic("ntsb/cases.json"));
  const marks = {
    en: ["AI incident investigation", "What it does", "How a scenario run works", "Published cases", "Boundaries", "not findings of fault"],
    ko: ["AI 사고조사", "하는 일", "시나리오 실행 방법", "공개 사례", "범위와 한계", "판정하지 않습니다"],
  };
  for (const [lang, path] of [["en", "ntsb/index.html"], ["ko", "ko/ntsb/index.html"]]) {
    const html = readPublic(path);
    const root = rootOf(html);
    const text = root.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    assert.ok(text.length > 1500, `${lang}: ${text.length} characters of static text`);
    assert.equal((html.match(/id="root"/g) || []).length, 1, lang);
    assert.equal((root.match(/<main\b/g) || []).length, 1, lang);
    assert.equal((root.match(/<h1\b/g) || []).length, 1, lang);
    assert.equal((root.match(/id="ntsb-static"/g) || []).length, 1, lang);
    for (const mark of marks[lang]) assert.ok(text.includes(mark), `${lang}: ${mark}`);
    // Nothing the strict CSP would refuse and no long dash: no script, style element, style attribute or event handler.
    assert.equal(/<script\b|<style\b|\sstyle=|\son[a-z]+\s*=/i.test(root), false, lang);
    assert.equal(/[\u2013\u2014]/.test(root), false, lang);
    const rows = [...root.matchAll(/<tr><td>[\s\S]*?<\/tr>/g)].map((match) => match[0]);
    assert.equal(rows.length, record.count, lang);
    record.cases.forEach((entry, index) => {
      assert.ok(rows[index].includes(`<a href="${entry.record_url}" target="_blank" rel="noopener noreferrer">${escapeHtml(entry.id)}</a>`), `${lang}: ${entry.id}`);
      assert.ok(rows[index].includes(`<td>${entry.incident_date}</td>`), `${lang}: ${entry.id} date`);
      assert.ok(rows[index].includes(`<td>${escapeHtml(entry.title[lang])}</td>`), `${lang}: ${entry.id} title`);
    });
    // The only scripts of the page: the module bundle and one JSON-LD data block that parses.
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)];
    assert.equal(scripts.length, 2, lang);
    assert.match(scripts[0][1], /type="module" crossorigin src="\/ntsb\/assets\/[^"/]+\.js"/);
    assert.equal(scripts[0][2], "");
    assert.equal(scripts[1][1], ' type="application/ld+json"');
    assert.equal(/[<>&]/.test(scripts[1][2]), false, lang);
    const data = JSON.parse(scripts[1][2]);
    assert.equal(data["@type"], "WebPage");
    assert.equal(data.url, `${site}/${lang === "ko" ? "ko/" : ""}ntsb/`);
    assert.equal(data.inLanguage, lang);
  }
});

test("React replaces the static copy on mount: the bundle renders into #root with createRoot and never hydrates it", () => {
  const record = JSON.parse(readPublic("ntsb/cases.json"));
  const bundle = readFileSync(new URL(record.bundle.slice(1), publicDir));
  const text = bundle.toString("utf8");
  assert.equal(createHash("sha256").update(bundle).digest("hex"), record.bundle_sha256);
  // createRoot(container).render clears the container's existing children on the first commit, so the
  // static copy cannot stay next to the console. hydrateRoot would try to reuse it instead.
  assert.equal((text.match(/createRoot\(document\.getElementById\("root"\)\)\.render\(/g) || []).length, 1);
  assert.equal(/hydrateRoot\(document/.test(text), false);
  // The static copy has its own ids and classes, none of which the console's script or stylesheet uses.
  const style = readPublic(readPublic("ntsb/index.html").match(/href="\/(ntsb\/assets\/[^"/]+\.css)"/)[1]);
  assert.equal(text.includes("ntsb-static"), false);
  assert.equal(style.includes("ntsb-static"), false);
  // cases.json lists exactly the scenarios the bundle carries.
  const carried = [...new Set([...text.matchAll(/AIID #(\d+)/g)].map((match) => Number(match[1])))].sort((a, b) => a - b);
  assert.deepEqual(record.cases.map((entry) => entry.aiid).sort((a, b) => a - b), carried);
  assert.equal(record.count, carried.length);
});

test("build_ntsb.py reads the same cases from the bundle, finishes a shell idempotently and refuses a bundle it cannot read completely", () => {
  const out = JSON.parse(runBuilder(`
import json
from pathlib import Path
public = build_ntsb.PUBLIC
record = json.loads((public / "ntsb/cases.json").read_text(encoding="utf-8"))
bundle = (public / record["bundle"].lstrip("/")).read_text(encoding="utf-8")
cases = build_ntsb.extract_cases(bundle)
stable = {}
for lang, path in (("en", "ntsb/index.html"), ("ko", "ko/ntsb/index.html")):
    page = (public / path).read_text(encoding="utf-8")
    stable[lang] = build_ntsb.finalize_shell(page, lang, cases) == page
refused = []
for broken in (bundle + 'x="AIID #999999"', bundle.replace('category:"security"', 'category:"unlisted"', 1), "no scenarios here"):
    try:
        build_ntsb.extract_cases(broken)
        refused.append(False)
    except ValueError:
        refused.append(True)
print(json.dumps({"same": cases == record["cases"], "stable": stable, "refused": refused}))
`));
  assert.deepEqual(out, { same: true, stable: { en: true, ko: true }, refused: [true, true, true] });
});

// review M3: the JSON-LD block writes "&", "<" and ">" as \u0026, \u003c and \u003e. Handed to re.subn as a
// replacement string, that text is a regex template and "\u" is a bad escape, so the head is spliced by a callback.
test("build_ntsb.py injects a JSON-LD block whose description holds &, < and > into <head> and reads it back unchanged", () => {
  const out = JSON.parse(runBuilder(`
import json, re
public = build_ntsb.PUBLIC
record = json.loads((public / "ntsb/cases.json").read_text(encoding="utf-8"))
description = 'Logs & evidence: replay <trace> when a > b, R&D, and a regex group \\\\1 or \\\\g<0>.'
result = {"description": description}
for lang, path in (("en", "ntsb/index.html"), ("ko", "ko/ntsb/index.html")):
    page = (public / path).read_text(encoding="utf-8")
    build_ntsb.PAGES[lang] = (build_ntsb.PAGES[lang][0], build_ntsb.PAGES[lang][1], description)
    try:
        once = build_ntsb.finalize_shell(page, lang, record["cases"])
    except re.error as error:
        result[lang] = {"error": str(error)}
        continue
    head = once.split("</head>")[0]
    blocks = re.findall(r'<script type="application/ld\\+json">(.*?)</script>', head, flags=re.S)
    result[lang] = {
        "blocks": len(blocks),
        "raw_has_markup": any(ch in blocks[0] for ch in "&<>"),
        "escapes": [blocks[0].count(code) for code in ("\\\\u0026", "\\\\u003c", "\\\\u003e")],
        "read_back": json.loads(blocks[0])["description"],
        "stable": build_ntsb.finalize_shell(once, lang, record["cases"]) == once,
        "one_head": once.count("</head>") == 1 and once.count("<head>") == 1,
        "body_same": once.split("</head>")[1] == page.split("</head>")[1],
    }
print(json.dumps(result))
`));
  assert.equal(out.description, "Logs & evidence: replay <trace> when a > b, R&D, and a regex group \\1 or \\g<0>.");
  const escapes = ["&", "<", ">"].map((mark) => out.description.split(mark).length - 1);
  assert.deepEqual(escapes, [2, 2, 3]);
  for (const lang of ["en", "ko"]) {
    assert.deepEqual(out[lang], {
      blocks: 1, raw_has_markup: false, escapes, read_back: out.description, stable: true, one_head: true, body_same: true,
    }, lang);
  }
});

// review L3: an in-place refresh builds both pages and the shared files in memory and writes only when all pass.
test("build_ntsb.py writes nothing when either page fails its check, and all four files when both pass", () => {
  const out = JSON.parse(runBuilder(`
import hashlib, json, tempfile
from pathlib import Path
public = build_ntsb.PUBLIC
record = json.loads((public / "ntsb/cases.json").read_text(encoding="utf-8"))
bundle_name = record["bundle"].removeprefix("/ntsb/")

def tree(root):
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(root.rglob("*")) if path.is_file()}

def fixture(root, ko_page, en_page=None):
    english, korean = root / "en", root / "ko"
    (english / "assets").mkdir(parents=True)
    korean.mkdir()
    (english / "index.html").write_text(en_page or (public / "ntsb/index.html").read_text(encoding="utf-8"), encoding="utf-8")
    (english / bundle_name).write_bytes((public / "ntsb" / bundle_name).read_bytes())
    (korean / "index.html").write_text(ko_page, encoding="utf-8")
    return english, korean

good_ko = (public / "ko/ntsb/index.html").read_text(encoding="utf-8")
good_en = (public / "ntsb/index.html").read_text(encoding="utf-8")
broken = {
    "ko_no_root": (good_ko.replace('<div id="root">', '<div id="app">', 1), None),
    "ko_wrong_lang": (good_ko.replace('<html lang="ko">', '<html lang="en">', 1), None),
    "ko_no_head": (good_ko.replace("</head>", "", 1), None),
    "en_no_root": (good_ko, good_en.replace('<div id="root">', '<div id="app">', 1)),
}
result = {"failures": {}}
for name, (ko_page, en_page) in broken.items():
    with tempfile.TemporaryDirectory(prefix="vericull-ntsb-l3-") as temporary:
        english, korean = fixture(Path(temporary), ko_page, en_page)
        before = tree(Path(temporary))
        try:
            build_ntsb.finish(english, korean)
            raised = False
        except ValueError:
            raised = True
        after = tree(Path(temporary))
        result["failures"][name] = {"raised": raised, "unchanged": after == before, "files": sorted(after)}

# A stale pair: the files exist with old bytes. A failed run must leave those bytes, not half of the new ones.
with tempfile.TemporaryDirectory(prefix="vericull-ntsb-l3-") as temporary:
    english, korean = fixture(Path(temporary), broken["ko_no_root"][0])
    (english / "cases.json").write_text("stale cases", encoding="utf-8")
    (english / "static.css").write_text("stale css", encoding="utf-8")
    before = tree(Path(temporary))
    try:
        build_ntsb.finish(english, korean)
        raised = False
    except ValueError:
        raised = True
    result["stale"] = {"raised": raised, "unchanged": tree(Path(temporary)) == before}

# A failure while writing: the fourth rename fails, and the three files already replaced get their bytes back.
with tempfile.TemporaryDirectory(prefix="vericull-ntsb-l3-") as temporary:
    english, korean = fixture(Path(temporary), good_ko.replace("AIID", "AIID ", 1))
    (english / "cases.json").write_text("stale cases", encoding="utf-8")
    before = tree(Path(temporary))
    real_replace, calls = build_ntsb.os.replace, []
    def failing_replace(source, target):
        calls.append(str(target))
        if len(calls) == 4:
            raise OSError("disk full")
        return real_replace(source, target)
    build_ntsb.os.replace = failing_replace
    try:
        build_ntsb.finish(english, korean)
        raised = False
    except OSError:
        raised = True
    finally:
        build_ntsb.os.replace = real_replace
    result["write_failure"] = {"raised": raised, "renames": len(calls), "unchanged": tree(Path(temporary)) == before}

with tempfile.TemporaryDirectory(prefix="vericull-ntsb-l3-") as temporary:
    english, korean = fixture(Path(temporary), good_ko)
    count = build_ntsb.finish(english, korean)
    after = tree(Path(temporary))
    installed = tree(public / "ntsb")
    result["success"] = {
        "count": count == record["count"],
        "files": sorted(after),
        "same_as_installed": all(after["en/" + name] == installed[name] for name in ("cases.json", "static.css", "index.html"))
            and after["ko/index.html"] == hashlib.sha256(good_ko.encode("utf-8")).hexdigest(),
    }
print(json.dumps(result))
`));
  const untouched = ["en/" + JSON.parse(readPublic("ntsb/cases.json")).bundle.slice("/ntsb/".length), "en/index.html", "ko/index.html"].sort();
  for (const name of ["ko_no_root", "ko_wrong_lang", "ko_no_head", "en_no_root"]) {
    assert.deepEqual(out.failures[name], { raised: true, unchanged: true, files: untouched }, name);
  }
  assert.deepEqual(out.stale, { raised: true, unchanged: true });
  assert.deepEqual(out.write_failure, { raised: true, renames: 4, unchanged: true });
  assert.deepEqual(out.success, {
    count: true, files: [...untouched, "en/cases.json", "en/static.css"].sort(), same_as_installed: true,
  });
});

// review L6: the copy tells the packaged scenarios from the ones the console shows.
test("build_ntsb.py refuses a pair in which only the Korean shell names a module bundle that is not on disk, and requests no write", () => {
  const out = JSON.parse(runBuilder(`
import hashlib, json, tempfile
from pathlib import Path
public = build_ntsb.PUBLIC
record = json.loads((public / "ntsb/cases.json").read_text(encoding="utf-8"))
bundle_name = record["bundle"].removeprefix("/ntsb/")
good_en = (public / "ntsb/index.html").read_text(encoding="utf-8")
good_ko = (public / "ko/ntsb/index.html").read_text(encoding="utf-8")
missing = "/ntsb/assets/index-not-built.js"

def tree(root):
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(root.rglob("*")) if path.is_file()}

def run(en_page, ko_page):
    with tempfile.TemporaryDirectory(prefix="vericull-ntsb-l3-") as temporary:
        english, korean = Path(temporary) / "en", Path(temporary) / "ko"
        (english / "assets").mkdir(parents=True)
        korean.mkdir()
        (english / "index.html").write_text(en_page, encoding="utf-8")
        (english / bundle_name).write_bytes((public / "ntsb" / bundle_name).read_bytes())
        (korean / "index.html").write_text(ko_page, encoding="utf-8")
        before = tree(Path(temporary))
        real_write, real_replace, writes, renames = build_ntsb.write_outputs, build_ntsb.os.replace, [], []
        def counting_write(outputs):
            writes.append(len(outputs))
            return real_write(outputs)
        def counting_replace(source, target):
            renames.append(str(target))
            return real_replace(source, target)
        build_ntsb.write_outputs, build_ntsb.os.replace = counting_write, counting_replace
        try:
            build_ntsb.finish(english, korean)
            error = ""
        except ValueError as problem:
            error = str(problem)
        finally:
            build_ntsb.write_outputs, build_ntsb.os.replace = real_write, real_replace
        return {"error": error, "writes": len(writes), "renames": len(renames), "unchanged": tree(Path(temporary)) == before}

print(json.dumps({
    "named_in_ko": good_ko.count('src="' + record["bundle"] + '"'),
    "ko_missing": run(good_en, good_ko.replace(record["bundle"], missing)),
    "en_missing": run(good_en.replace(record["bundle"], missing), good_ko),
    "both_present": run(good_en, good_ko),
}))
`));
  assert.equal(out.named_in_ko, 1);
  assert.match(out.ko_missing.error, /^The ko shell names a module bundle that is not on disk: \/ntsb\/assets\/index-not-built\.js$/);
  assert.deepEqual([out.ko_missing.writes, out.ko_missing.renames, out.ko_missing.unchanged], [0, 0, true]);
  assert.notEqual(out.en_missing.error, "");
  assert.deepEqual([out.en_missing.writes, out.en_missing.renames, out.en_missing.unchanged], [0, 0, true]);
  assert.deepEqual([out.both_present.error, out.both_present.writes, out.both_present.renames, out.both_present.unchanged], ["", 1, 4, false]);
});

test("the NTSB reading copy separates the scenarios packaged in the bundle from the subset the console shows", () => {
  const record = JSON.parse(readPublic("ntsb/cases.json"));
  const bundle = readFileSync(new URL(record.bundle.slice(1), publicDir), "utf8");
  // The console keeps the packaged list unless the API names a non-empty list of incident IDs.
  assert.match(bundle, /\?\.incidentIds\?\.length\?\w+\.filter\(\w+=>\w+\.incidentIds\.includes\(\w+\.numericId\)\):\w+/);
  const marks = {
    en: [
      `The page bundle packages ${record.count} scenarios`, `cases.json list all ${record.count}.`,
      `The interactive console can show fewer than ${record.count}.`, "returns a non-empty list of the incident IDs it can run",
      "shows only the packaged scenarios with those IDs", `When the API returns no such list, the console shows all ${record.count}.`,
    ],
    ko: [
      `시나리오 ${record.count}건이 들어 있습니다`, `파일에는 이 ${record.count}건이 모두 실려 있습니다`,
      `조사 콘솔에 보이는 시나리오는 ${record.count}건보다 적을 수 있습니다`, "사고 ID를 한 건 이상 알려 주면",
      "그 ID의 시나리오만 보여 줍니다", `API가 ID를 알려 주지 않으면 콘솔은 ${record.count}건을 모두 보여 줍니다`,
    ],
  };
  const gone = { en: "the console lists only those", ko: "콘솔은 그 사고만 보여 줍니다" };
  for (const [lang, path] of [["en", "ntsb/index.html"], ["ko", "ko/ntsb/index.html"]]) {
    const text = rootOf(readPublic(path)).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
    for (const mark of marks[lang]) assert.ok(text.includes(mark), `${lang}: ${mark}`);
    assert.equal(text.includes(gone[lang]), false, lang);
  }
});
