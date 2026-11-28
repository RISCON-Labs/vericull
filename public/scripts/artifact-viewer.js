// RISCON Labs Shared Artifact Inspector Modal (CSP-strict, zero inline styles,
// zero dependencies, EN/KO auto-localized, live Web Crypto SHA-256).
(function () {
  if (typeof window === "undefined" || window.__risconArtifactViewerInit) return;
  window.__risconArtifactViewerInit = true;

  var INSPECTABLE_RE = /\.(?:json|jsonl|csv|txt|md|sarif|yml|yaml|xml|log|sha256|py|c|h|v|sv|m)$/i;
  var MAX_PREVIEW_LINES = 400;
  var MAX_TABLE_ROWS = 150;
  var MAX_TABLE_COLS = 40;
  var MAX_LINE_MARKS = 200;
  // P3-N7: hard budget of one preview render, whatever "Show more" asks for. A page is
  // MAX_PREVIEW_LINES lines; at most MAX_PREVIEW_PAGES pages, MAX_RENDER_CHARS characters of line
  // text and MAX_TOTAL_MARKS search marks are ever put into the DOM at once.
  var MAX_PREVIEW_PAGES = 5;
  var MAX_RENDER_CHARS = 1000000;
  var MAX_TOTAL_MARKS = 2000;
  var MAX_FETCH_BYTES = 10 * 1024 * 1024;
  var MAX_PRETTY_BYTES = 2 * 1024 * 1024;
  var MAX_CACHE_ENTRIES = 12;
  var BIG_JSON_INT_RE = /(?:^|[\s,:\[])-?\d{16,}(?=[\s,\]}]|$)/;

  function isKo() {
    return String(document.documentElement.lang || "").toLowerCase().startsWith("ko");
  }

  function esc(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function escapeRegex(s) {
    return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function buildSearchRegex(query) {
    if (!query) return null;
    try {
      return new RegExp(escapeRegex(query), "gi");
    } catch (_) {
      return null;
    }
  }

  function safeDecodeName(raw) {
    try {
      return decodeURIComponent(raw);
    } catch (_) {
      return raw;
    }
  }

  function formatBytes(n) {
    if (n < 1024) return n.toLocaleString("en-US") + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB (" + n.toLocaleString("en-US") + " B)";
    return (n / (1024 * 1024)).toFixed(2) + " MB (" + n.toLocaleString("en-US") + " B)";
  }

  function fileBadge(pathname) {
    var lower = pathname.toLowerCase();
    if (lower.endsWith(".sarif.json") || lower.endsWith(".sarif")) return "SARIF";
    var ext = lower.split(".").pop();
    if (ext === "json") return "JSON";
    if (ext === "jsonl") return "JSONL";
    if (ext === "csv") return "CSV";
    if (ext === "md") return "MARKDOWN";
    if (ext === "yml" || ext === "yaml") return "YAML";
    if (ext === "xml") return "XML";
    if (ext === "log") return "LOG";
    if (ext === "v" || ext === "sv") return "VERILOG";
    if (ext === "py") return "PYTHON";
    if (ext === "c" || ext === "h") return "C11";
    if (ext === "m") return "MATPOWER";
    if (ext === "sha256") return "SHA-256";
    if (ext === "txt") return "TEXT";
    return ext.toUpperCase();
  }

  async function computeSha256(buf) {
    if (!window.crypto || !window.crypto.subtle) return null;
    try {
      var hash = await window.crypto.subtle.digest("SHA-256", buf);
      return Array.from(new Uint8Array(hash), function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    } catch (_) {
      return null;
    }
  }

  // Highlights query inside RAW unescaped text and HTML-escapes every slice,
  // avoiding HTML entity corruption (&quot;, &amp;, &lt;, &gt;) and Unicode
  // case-folding length skew.
  function highlightPlain(text, searchRe, budget) {
    if (!searchRe) return esc(text);
    searchRe.lastIndex = 0;
    var out = "";
    var last = 0;
    var m;
    while ((m = searchRe.exec(text)) !== null) {
      if (m[0].length === 0) break;
      if (budget && budget.left <= 0) break;
      if (m.index > last) out += esc(text.slice(last, m.index));
      out += '<mark class="rav-mark">' + esc(m[0]) + "</mark>";
      if (budget) budget.left -= 1;
      last = m.index + m[0].length;
    }
    if (last < text.length) out += esc(text.slice(last));
    return out;
  }

  function highlightJsonLine(line, searchRe, sharedBudget) {
    var re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    var out = "";
    var last = 0;
    var budget = searchRe ? sharedBudget || { left: MAX_LINE_MARKS } : null;
    var m;
    while ((m = re.exec(line)) !== null) {
      if (m.index > last) out += highlightPlain(line.slice(last, m.index), searchRe, budget);
      if (m[1] !== undefined) {
        if (m[2]) {
          out += '<span class="rav-tok-key">' + highlightPlain(m[1], searchRe, budget) + "</span>" + highlightPlain(m[2], searchRe, budget);
        } else {
          out += '<span class="rav-tok-str">' + highlightPlain(m[1], searchRe, budget) + "</span>";
        }
      } else if (m[3] !== undefined) {
        out += '<span class="rav-tok-lit">' + highlightPlain(m[3], searchRe, budget) + "</span>";
      } else {
        out += '<span class="rav-tok-num">' + highlightPlain(m[0], searchRe, budget) + "</span>";
      }
      last = re.lastIndex;
    }
    if (last < line.length) out += highlightPlain(line.slice(last), searchRe, budget);
    return out;
  }

  async function readBoundedResponseBytes(res, maxBytes, ko) {
    var limitErr = ko ? "파일이 너무 커서(10MB 초과) 내려받기로 확인해 주세요." : "File exceeds 10 MB preview limit; use Download.";
    if (!res.body || typeof res.body.getReader !== "function") {
      var buf = await res.arrayBuffer();
      if (buf.byteLength > maxBytes) throw new Error(limitErr);
      return buf;
    }
    var reader = res.body.getReader();
    var chunks = [];
    var total = 0;
    try {
      while (true) {
        var step = await reader.read();
        if (step.done) break;
        var chunk = step.value;
        if (!chunk || chunk.byteLength === 0) continue;
        total += chunk.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch (_) {}
          throw new Error(limitErr);
        }
        chunks.push(chunk);
      }
    } finally {
      try { reader.releaseLock(); } catch (_) {}
    }
    var out = new Uint8Array(total);
    var offset = 0;
    for (var i = 0; i < chunks.length; i++) {
      out.set(chunks[i], offset);
      offset += chunks[i].byteLength;
    }
    return out.buffer;
  }

// <review-pure name="findDuplicateJsonName">
// R5-16: the first member name that occurs twice in one object of a JSON text that JSON.parse
// already accepted, or null. Used to refuse a formatted reading of an ambiguous file.
function findDuplicateJsonName(text) {
  var stack = [];
  var i = 0;
  var n = text.length;
  while (i < n) {
    var ch = text[i];
    if (ch === '"') {
      var j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      var top = stack[stack.length - 1];
      if (top && top.obj && top.expectKey) {
        var name;
        try {
          name = JSON.parse(text.slice(i, j + 1));
        } catch (_) {
          return "";
        }
        if (top.keys.has(name)) return name;
        top.keys.add(name);
        top.expectKey = false;
      }
      i = j + 1;
      continue;
    }
    if (ch === "{") stack.push({ obj: true, keys: new Set(), expectKey: true });
    else if (ch === "[") stack.push({ obj: false });
    else if (ch === "}" || ch === "]") stack.pop();
    else if (ch === ",") {
      var cur = stack[stack.length - 1];
      if (cur && cur.obj) cur.expectKey = true;
    }
    i++;
  }
  return null;
}
// </review-pure>

  function extractSummaryChips(obj) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return [];
    var chips = [];
    function pick(k, label) {
      if (obj[k] !== undefined && obj[k] !== null && typeof obj[k] !== "object") {
        var val = String(obj[k]);
        if (val.length <= 42) chips.push([label || k, val]);
      }
    }
    pick("schema", "schema");
    pick("version", "version");
    pick("release_id", "release");
    pick("track", "track");
    pick("agrees", "agrees");
    pick("status", "status");
    pick("verdict", "verdict");
    pick("disposition", "disposition");
    if (obj.composite_score === null) chips.push(["composite_score", "null"]);
    if (Array.isArray(obj.runs)) chips.push(["runs", String(obj.runs.length)]);
    if (obj.counts && typeof obj.counts === "object" && !Array.isArray(obj.counts)) {
      var entries = Object.entries(obj.counts).filter(function (e) {
        return typeof e[1] !== "object";
      }).slice(0, 3);
      for (var i = 0; i < entries.length; i++) {
        chips.push([entries[i][0], String(entries[i][1])]);
      }
    }
    return chips.slice(0, 6);
  }

  // <review-pure name="parseCsvPreview">
  // RFC 4180 quoted CSV row preview parser. At most MAX_TABLE_ROWS + 1 rows and MAX_TABLE_COLS
  // cells per row are kept; the text of cells past either limit is not accumulated at all, only
  // counted, so a short header over very wide rows cannot grow the table without bound.
  function parseCsvPreview(text) {
    var rows = [];
    var row = [];
    var cell = "";
    var inQuotes = false;
    var totalNonEmptyRows = 0;
    var maxCapture = MAX_TABLE_ROWS + 1;
    var len = text.length;
    var rowCells = 0;          // cells seen in the current row, kept or not
    var rowHasText = false;    // whether the current row has any character outside separators
    var cellLen = 0;           // characters seen in the current cell, kept or not
    var maxCols = 0;           // widest row seen
    var omittedCells = 0;      // cells past MAX_TABLE_COLS in the captured rows

    function keeping() {
      return rows.length < maxCapture && rowCells < MAX_TABLE_COLS;
    }
    function endCell() {
      if (rows.length < maxCapture) {
        if (rowCells < MAX_TABLE_COLS) row.push(cell);
        else omittedCells += 1;
      }
      rowCells += 1;
      cell = "";
      cellLen = 0;
    }
    function endRow() {
      endCell();
      if (rowCells > 1 || rowHasText) {
        totalNonEmptyRows += 1;
        if (rowCells > maxCols) maxCols = rowCells;
        if (rows.length < maxCapture) rows.push(row);
      }
      row = [];
      rowCells = 0;
      rowHasText = false;
    }

    for (var i = 0; i < len; i++) {
      var ch = text[i];
      if (inQuotes) {
        if (ch === '"') {
          if (i + 1 < len && text[i + 1] === '"') {
            if (keeping()) cell += '"';
            cellLen += 1;
            rowHasText = true;
            i += 1;
          } else {
            inQuotes = false;
          }
        } else {
          if (keeping()) cell += ch;
          cellLen += 1;
          rowHasText = true;
        }
      } else if (ch === '"' && cellLen === 0) {
        inQuotes = true;
      } else if (ch === ",") {
        endCell();
      } else if (ch === "\r" || ch === "\n") {
        if (ch === "\r" && i + 1 < len && text[i + 1] === "\n") i += 1;
        endRow();
      } else {
        if (keeping()) cell += ch;
        cellLen += 1;
        rowHasText = true;
      }
    }
    if (cellLen > 0 || rowCells > 0) endRow();
    return {
      totalRows: Math.max(0, totalNonEmptyRows - 1),
      rows: rows,
      maxCols: maxCols,
      colsTruncated: maxCols > MAX_TABLE_COLS,
      omittedCells: omittedCells,
    };
  }
  // </review-pure>

  // <review-pure name="capRowCells">
  // The cells of one table row as rendered: never more than MAX_TABLE_COLS, whatever the header.
  function capRowCells(cells) {
    return cells.length > MAX_TABLE_COLS ? cells.slice(0, MAX_TABLE_COLS) : cells;
  }
  // </review-pure>

  // <review-pure name="previewWindow">
  // P3-N7: the lines one preview render shows. Only the lines that will be rendered are kept: a
  // search counts every matching line and every hit, but retains at most the rows of the pages
  // asked for. The kept text never exceeds MAX_RENDER_CHARS (a longer line is cut and marked), and
  // the page count is capped at MAX_PREVIEW_PAGES, so "Show more" cannot grow the DOM without bound.
  function previewWindow(lines, searchRe, pages) {
    var wanted = Math.min(Math.max(1, Math.floor(Number(pages) || 1)), MAX_PREVIEW_PAGES);
    var lineCap = wanted * MAX_PREVIEW_LINES;
    var items = [];
    var chars = 0;
    var budgetHit = false;
    var total = 0;
    var hitCount = 0;
    for (var i = 0; i < lines.length; i++) {
      var text = lines[i];
      if (searchRe) {
        searchRe.lastIndex = 0;
        var hits = 0;
        var hm;
        while ((hm = searchRe.exec(text)) !== null) {
          if (hm[0].length === 0) break;
          hits += 1;
        }
        if (hits === 0) continue;
        hitCount += hits;
      }
      total += 1;
      if (budgetHit || items.length >= lineCap) continue;
      var room = MAX_RENDER_CHARS - chars;
      if (text.length > room) {
        budgetHit = true;
        if (room > 0) {
          items.push({ num: i + 1, text: text.slice(0, room), cut: true });
          chars += room;
        }
        continue;
      }
      items.push({ num: i + 1, text: text, cut: false });
      chars += text.length;
    }
    var hidden = total - items.length;
    return {
      items: items,
      total: total,
      hitCount: hitCount,
      hidden: hidden,
      budgetHit: budgetHit,
      pages: wanted,
      canShowMore: hidden > 0 && !budgetHit && wanted < MAX_PREVIEW_PAGES,
    };
  }
  // </review-pure>

  // <review-pure name="decodeArtifactText">
  // UTF-8 text for the preview and the Copy button. The bytes are decoded strictly first, keeping a
  // leading byte order mark as U+FEFF; bytes that are not valid UTF-8 are decoded with
  // replacement characters and flagged, because that text is no longer the published bytes.
  function decodeArtifactText(buf) {
    try {
      return { text: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(buf), lossy: false };
    } catch (_) {
      return { text: new TextDecoder("utf-8", { ignoreBOM: true }).decode(buf), lossy: true };
    }
  }
  // </review-pure>

  var dialog = null;
  var els = null;
  var cache = new Map();
  var lastTrigger = null;
  var current = null;
  var activeReqId = 0;
  var activeController = null;
  var copyTimer = 0;
  var copyGen = 0;
  var activeDownloadUrl = null;

  // P3-N8: binds Download to the Blob of the hashed bytes. Returns true only when that worked; the
  // titles of Download and Copy say "exact bytes" only then.
  function bindDownloadBlob(blob) {
    var bound = false;
    if (blob && typeof URL === "function" && typeof URL.createObjectURL === "function") {
      try {
        revokeDownloadUrl();
        activeDownloadUrl = URL.createObjectURL(blob);
        els.download.href = activeDownloadUrl;
        bound = typeof activeDownloadUrl === "string" && activeDownloadUrl.length > 0;
      } catch (_) {
        activeDownloadUrl = null;
        bound = false;
      }
    }
    if (!bound) {
      var ko = isKo();
      els.download.setAttribute("title", ko
        ? "파일을 다시 받아옵니다. 여기서 해시한 바이트와 같다고 보장하지 않습니다."
        : "Fetches the file again; it is not guaranteed to be the bytes hashed here.");
      els.copy.setAttribute("title", ko
        ? "UTF-8로 해석한 텍스트를 복사합니다."
        : "Copies the UTF-8 decoded text.");
    }
    return bound;
  }

  // <review-pure name="downloadScopeText">
  // What the SHA-256 line says about Download: exact bytes only when Download is bound to the
  // hashed Blob, otherwise that Download is a fresh fetch of the URL.
  function downloadScopeText(blobBound, ko) {
    if (blobBound) return ko ? " (내려받기 원본 바이트)" : " (exact bytes via Download)";
    return ko ? " (내려받기는 새로 받아옴: 같은 바이트라는 보장 없음)" : " (Download is a fresh fetch: not guaranteed to be these bytes)";
  }
  // </review-pure>

  function revokeDownloadUrl() {
    if (!activeDownloadUrl) return;
    try {
      URL.revokeObjectURL(activeDownloadUrl);
    } catch (_) {
      // Ignore revoke errors.
    }
    activeDownloadUrl = null;
  }

  function cacheSet(key, entry) {
    if (cache.has(key)) cache.delete(key);
    cache.set(key, entry);
    if (cache.size > MAX_CACHE_ENTRIES) {
      var oldest = cache.keys().next().value;
      if (oldest !== undefined) cache.delete(oldest);
    }
  }

  function resetCopyButton() {
    copyGen += 1;
    clearTimeout(copyTimer);
    copyTimer = 0;
    if (!els || !els.copy) return;
    delete els.copy.dataset.done;
    var span = els.copy.querySelector("span") || els.copy;
    span.textContent = isKo() ? "텍스트 복사" : "Copy text";
  }

  function abortInFlight() {
    activeReqId += 1;
    if (activeController) {
      try {
        activeController.abort();
      } catch (_) {
        // Ignore abort errors.
      }
      activeController = null;
    }
  }

  function closeViewer() {
    document.documentElement.classList.remove("rav-scroll-lock");
    if (dialog && dialog.open) dialog.close();
  }

  function ensureDialog() {
    if (dialog) return dialog;
    dialog = document.createElement("dialog");
    dialog.id = "riscon-artifact-viewer";
    dialog.className = "rav-dialog";
    dialog.setAttribute("aria-labelledby", "rav-title");
    dialog.setAttribute("aria-describedby", "rav-meta");
    dialog.innerHTML =
      '<div class="rav-shell">' +
        '<header class="rav-head">' +
          '<div class="rav-title-row">' +
            '<span class="rav-badge" data-rav-badge>JSON</span>' +
            '<div class="rav-title-copy">' +
              '<h2 id="rav-title" data-rav-title>Artifact</h2>' +
              '<p class="rav-path" data-rav-path></p>' +
            '</div>' +
          '</div>' +
          '<div class="rav-actions">' +
            '<button type="button" class="rav-btn" data-rav-copy><span>Copy text</span></button>' +
            '<a class="rav-btn" data-rav-download href="#" download>Download</a>' +
            '<a class="rav-btn" data-rav-raw href="#" target="_blank" rel="noopener noreferrer">Open raw</a>' +
            '<button type="button" class="rav-close" data-rav-close aria-label="Close">' +
              '<svg viewBox="0 0 18 18" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><path d="M4.5 4.5l9 9M13.5 4.5l-9 9"/></svg>' +
            '</button>' +
          '</div>' +
        '</header>' +
        '<div class="rav-subbar">' +
          '<p id="rav-meta" class="rav-meta" data-rav-meta></p>' +
          '<div class="rav-chips" data-rav-chips hidden></div>' +
          '<div class="rav-tools">' +
            '<label class="rav-sr" for="rav-search" data-rav-search-label>Search artifact contents</label>' +
            '<input id="rav-search" class="rav-search" type="search" data-rav-search autocomplete="off" spellcheck="false">' +
            '<span class="rav-matches" data-rav-matches aria-live="polite"></span>' +
            '<button type="button" class="rav-mode" data-rav-mode hidden></button>' +
          '</div>' +
        '</div>' +
        '<div class="rav-scroll">' +
          '<div class="rav-body" data-rav-body></div>' +
          '<div class="rav-more-wrap"><button type="button" class="rav-btn" data-rav-more hidden></button></div>' +
        '</div>' +
      '</div>';
    document.body.appendChild(dialog);

    els = {
      title: dialog.querySelector("[data-rav-title]"),
      path: dialog.querySelector("[data-rav-path]"),
      badge: dialog.querySelector("[data-rav-badge]"),
      meta: dialog.querySelector("[data-rav-meta]"),
      chips: dialog.querySelector("[data-rav-chips]"),
      search: dialog.querySelector("[data-rav-search]"),
      searchLabel: dialog.querySelector("[data-rav-search-label]"),
      matches: dialog.querySelector("[data-rav-matches]"),
      mode: dialog.querySelector("[data-rav-mode]"),
      copy: dialog.querySelector("[data-rav-copy]"),
      download: dialog.querySelector("[data-rav-download]"),
      raw: dialog.querySelector("[data-rav-raw]"),
      close: dialog.querySelector("[data-rav-close]"),
      body: dialog.querySelector("[data-rav-body]"),
      more: dialog.querySelector("[data-rav-more]"),
    };

    dialog.addEventListener("close", function () {
      abortInFlight();
      resetCopyButton();
      revokeDownloadUrl();
      current = null;
      document.documentElement.classList.remove("rav-scroll-lock");
      if (lastTrigger && typeof lastTrigger.focus === "function" && lastTrigger.isConnected) {
        lastTrigger.focus();
      }
      lastTrigger = null;
    });
    dialog.addEventListener("click", function (ev) {
      if (ev.target === dialog) closeViewer();
    });
    els.close.addEventListener("click", closeViewer);

    var debounce = 0;
    els.search.addEventListener("input", function () {
      clearTimeout(debounce);
      debounce = setTimeout(renderContent, 90);
    });

    els.mode.addEventListener("click", function () {
      if (!current) return;
      if (current.isJsonKind) {
        current.mode = current.mode === "pretty" ? "raw" : "pretty";
      } else if (current.ext === "csv") {
        current.mode = current.mode === "table" ? "raw" : "table";
      }
      renderContent();
    });

    els.more.addEventListener("click", function () {
      if (!current) return;
      // One more page, never past the hard budget in previewWindow.
      current.pages = Math.min(MAX_PREVIEW_PAGES, (current.pages || 1) + 1);
      renderContent();
    });

    els.copy.addEventListener("click", async function () {
      if (!current) return;
      var myGen = ++copyGen;
      var ko = isKo();
      var span = els.copy.querySelector("span") || els.copy;
      // Copies the UTF-8 decoded text of the artifact. That is not a byte-exact copy: the SHA-256
      // shown above is of the raw bytes, which only Download (the raw Blob) reproduces exactly.
      var text = current.rawText;
      clearTimeout(copyTimer);
      try {
        if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
          throw new Error("clipboard_unavailable");
        }
        await navigator.clipboard.writeText(text);
        if (myGen !== copyGen) return;
        els.copy.dataset.done = "";
        span.textContent = ko ? "복사됨" : "Copied";
      } catch (_) {
        if (myGen !== copyGen) return;
        delete els.copy.dataset.done;
        span.textContent = ko ? "복사 실패" : "Copy failed";
      }
      copyTimer = setTimeout(function () {
        if (myGen !== copyGen) return;
        delete els.copy.dataset.done;
        span.textContent = isKo() ? "텍스트 복사" : "Copy text";
        copyTimer = 0;
      }, 1600);
    });

    return dialog;
  }

  function syncLocaleChrome() {
    var ko = isKo();
    var copySpan = els.copy.querySelector("span");
    if (copySpan && !els.copy.hasAttribute("data-done")) copySpan.textContent = ko ? "텍스트 복사" : "Copy text";
    els.download.textContent = ko ? "내려받기" : "Download";
    els.copy.setAttribute("title", ko
      ? "UTF-8로 해석한 텍스트를 복사합니다. SHA-256과 같은 원본 바이트는 내려받기로 받습니다."
      : "Copies the UTF-8 decoded text. Download gives the exact bytes the SHA-256 covers.");
    els.download.setAttribute("title", ko ? "SHA-256과 같은 원본 바이트" : "The exact bytes the SHA-256 covers");
    els.raw.textContent = ko ? "원본 새 탭" : "Open raw";
    els.close.setAttribute("aria-label", ko ? "아티팩트 창 닫기" : "Close artifact viewer");
    els.search.setAttribute("placeholder", ko ? "키, 숫자, 해시 검색..." : "Filter by key, number or hash...");
    els.searchLabel.textContent = ko ? "아티팩트 내용 검색" : "Search artifact contents";
  }

  function renderContent() {
    if (!current || !els) return;
    var ko = isKo();
    var query = (els.search.value || "").trim();
    var searchRe = buildSearchRegex(query);
    var isPrettyJson = current.isJsonKind && current.mode === "pretty" && current.prettyText !== null;
    var isCsvTable = current.ext === "csv" && current.mode === "table";

    if (current.isJsonKind && current.prettyText !== null) {
      els.mode.hidden = false;
      els.mode.textContent = current.mode === "pretty"
        ? (ko ? "원본 JSON" : "Raw JSON")
        : (ko ? "정렬된 JSON" : "Formatted JSON");
    } else if (current.ext === "csv" && !query) {
      els.mode.hidden = false;
      els.mode.textContent = current.mode === "table"
        ? (ko ? "원본 CSV" : "Raw CSV")
        : (ko ? "표로 보기" : "Table view");
    } else {
      els.mode.hidden = true;
    }

    if (isCsvTable && !query) {
      var parsed = parseCsvPreview(current.rawText);
      // Columns are capped per row, independently of how wide the header is: the parser keeps at
      // most MAX_TABLE_COLS cells of any row and says whether any row was wider.
      var colTruncated = parsed.colsTruncated;
      var head = capRowCells(parsed.rows[0] || []);
      var dataRows = parsed.rows.slice(1);
      var thead = "<thead><tr>" + head.map(function (c) { return '<th scope="col">' + esc(c) + "</th>"; }).join("") + (colTruncated ? '<th scope="col">...</th>' : "") + "</tr></thead>";
      var tbody = "<tbody>" + dataRows.map(function (r) {
        var cells = capRowCells(r);
        return "<tr>" + cells.map(function (c) { return '<td class="rav-cell-mono">' + esc(c) + "</td>"; }).join("") + (colTruncated ? '<td class="rav-cell-mono">...</td>' : "") + "</tr>";
      }).join("") + "</tbody>";
      els.body.innerHTML = '<div class="rav-table-wrap"><table class="rav-table">' + thead + tbody + "</table></div>";
      els.matches.textContent = (ko
        ? "총 " + parsed.totalRows.toLocaleString("en-US") + "행 중 " + dataRows.length.toLocaleString("en-US") + "행 표시"
        : "Showing " + dataRows.length.toLocaleString("en-US") + " of " + parsed.totalRows.toLocaleString("en-US") + " rows") +
        (colTruncated
          ? (ko
            ? " · " + parsed.maxCols.toLocaleString("en-US") + "열 중 " + MAX_TABLE_COLS + "열 표시"
            : " · showing " + MAX_TABLE_COLS + " of " + parsed.maxCols.toLocaleString("en-US") + " columns")
          : "");
      els.more.hidden = true;
      return;
    }

    var sourceText = isPrettyJson ? current.prettyText : current.rawText;
    var allLines = sourceText.split(/\r?\n/);
    var filtered = Boolean(searchRe);
    var view = previewWindow(allLines, searchRe, current.pages);
    var slice = view.items;
    // One mark budget for the whole render, not one per line.
    var marks = { left: MAX_TOTAL_MARKS };
    var cutMark = '<span class="rav-ln">' + esc(ko ? "...(잘림)" : "...(cut)") + "</span>";

    if (filtered) {
      els.matches.textContent = ko
        ? view.hitCount.toLocaleString("en-US") + "건 일치 (" + view.total.toLocaleString("en-US") + "행)"
        : view.hitCount.toLocaleString("en-US") + " matches (" + view.total.toLocaleString("en-US") + " lines)";
      if (slice.length === 0) {
        els.body.innerHTML = '<p class="rav-empty">' + esc(ko ? "일치하는 내용이 없습니다." : "No matching lines found.") + "</p>";
      } else {
        els.body.innerHTML = '<pre class="rav-pre"><code>' + slice.map(function (item) {
          var rendered = isPrettyJson
            ? highlightJsonLine(item.text, searchRe, marks)
            : highlightPlain(item.text, searchRe, marks);
          return '<span class="rav-line"><span class="rav-ln">' + item.num + '</span><span class="rav-code">' + rendered + "</span>" + (item.cut ? cutMark : "") + "</span>";
        }).join("") + "</code></pre>";
      }
    } else {
      els.matches.textContent = ko
        ? allLines.length.toLocaleString("en-US") + "행"
        : allLines.length.toLocaleString("en-US") + " lines";
      els.body.innerHTML = '<pre class="rav-pre"><code>' + slice.map(function (item) {
        var rendered = isPrettyJson ? highlightJsonLine(item.text, null) : esc(item.text);
        return '<span class="rav-line"><span class="rav-ln">' + item.num + '</span><span class="rav-code">' + rendered + "</span>" + (item.cut ? cutMark : "") + "</span>";
      }).join("") + "</code></pre>";
    }

    if (view.canShowMore) {
      var next = Math.min(view.hidden, MAX_PREVIEW_LINES);
      els.more.hidden = false;
      els.more.disabled = false;
      els.more.textContent = ko
        ? "다음 " + next.toLocaleString("en-US") + "행 보기 (남은 " + view.hidden.toLocaleString("en-US") + "행)"
        : "Show next " + next.toLocaleString("en-US") + " lines (" + view.hidden.toLocaleString("en-US") + " remaining)";
    } else if (view.hidden > 0 || view.budgetHit) {
      // The preview budget is spent: the rest is not put on the page. Download or Open raw shows it.
      els.more.hidden = false;
      els.more.disabled = true;
      els.more.textContent = ko
        ? "미리보기 한도: " + view.hidden.toLocaleString("en-US") + "행은 표시하지 않습니다. 내려받기나 원본 새 탭으로 보십시오."
        : "Preview limit reached: " + view.hidden.toLocaleString("en-US") + " more lines are not shown. Use Download or Open raw.";
    } else {
      els.more.hidden = true;
      els.more.disabled = false;
    }
  }

  async function openArtifact(urlObj, triggerEl) {
    ensureDialog();
    abortInFlight();
    resetCopyButton();
    revokeDownloadUrl();
    syncLocaleChrome();

    var myReqId = activeReqId;
    var controller = typeof AbortController === "function" ? new AbortController() : null;
    activeController = controller;
    current = null;
    lastTrigger = triggerEl;

    var ko = isKo();
    var pathname = urlObj.pathname;
    var rawFilename = pathname.split("/").pop() || pathname;
    var filename = safeDecodeName(rawFilename);
    var customDownload = triggerEl && triggerEl.getAttribute ? (triggerEl.getAttribute("download") || "").trim() : "";
    var ext = filename.includes(".") ? filename.split(".").pop().toLowerCase() : "txt";
    var isJsonKind = ext === "json" || ext === "sarif";

    var rawUrl = new URL(urlObj.href);
    rawUrl.searchParams.delete("download");

    els.title.textContent = filename;
    els.path.textContent = safeDecodeName(pathname);
    els.badge.textContent = fileBadge(pathname);
    els.download.href = urlObj.href;
    els.download.setAttribute("download", customDownload || filename);
    els.raw.href = rawUrl.href;
    els.search.value = "";
    els.matches.textContent = "";
    els.chips.innerHTML = "";
    els.chips.hidden = true;
    els.mode.hidden = true;
    els.more.hidden = true;
    els.meta.textContent = ko ? "아티팩트를 불러오고 SHA-256을 계산하는 중..." : "Loading artifact and computing SHA-256...";
    els.body.innerHTML = '<p class="rav-empty">' + esc(ko ? "불러오는 중..." : "Loading...") + "</p>";

    document.documentElement.classList.add("rav-scroll-lock");
    if (!dialog.open) dialog.showModal();
    els.close.focus();

    try {
      var entry = cache.get(urlObj.href);
      if (!entry) {
        var fetchOpts = { credentials: "same-origin" };
        if (controller) fetchOpts.signal = controller.signal;
        var res = await fetch(urlObj.href, fetchOpts);
        if (myReqId !== activeReqId || !dialog.open) return;
        if (!res.ok) throw new Error("HTTP " + res.status);
        if (res.url) {
          var finalUrl = new URL(res.url, location.href);
          if (finalUrl.origin !== location.origin) throw new Error(ko ? "다른 출처로 리디렉션됨" : "Unexpected cross-origin redirect");
        }
        var contentType = (res.headers.get("content-type") || "").toLowerCase();
        if (contentType.includes("text/html") || contentType.includes("application/xhtml+xml")) {
          throw new Error(ko ? "HTML 문서가 반환되어 미리보기를 중단했습니다." : "Unexpected HTML response for artifact URL.");
        }
        var declaredLen = Number(res.headers.get("content-length") || "0");
        if (Number.isFinite(declaredLen) && declaredLen > MAX_FETCH_BYTES) {
          throw new Error(ko ? "파일이 너무 커서(10MB 초과) 내려받기로 확인해 주세요." : "File exceeds 10 MB preview limit; use Download.");
        }
        var buf = await readBoundedResponseBytes(res, MAX_FETCH_BYTES, ko);
        if (myReqId !== activeReqId || !dialog.open) return;
        var sha256 = await computeSha256(buf);
        if (myReqId !== activeReqId || !dialog.open) return;
        var decoded = decodeArtifactText(buf);
        var rawText = decoded.text;
        var prettyText = null;
        var chips = [];
        var ambiguousName = null;
        if (isJsonKind && buf.byteLength <= MAX_PRETTY_BYTES) {
          try {
            var parsedJson = JSON.parse(rawText);
            // R5-16: JSON.parse keeps only the last of two members with the same name. Such a
            // file is shown as raw text with a warning: no summary chips and no formatted view
            // are derived from a reading that silently dropped a conflicting value.
            ambiguousName = findDuplicateJsonName(rawText);
            if (ambiguousName === null) {
              chips = extractSummaryChips(parsedJson);
              if (!BIG_JSON_INT_RE.test(rawText)) {
                var formatted = JSON.stringify(parsedJson, null, 2);
                if (formatted.length <= MAX_PRETTY_BYTES * 2) prettyText = formatted;
              }
            }
          } catch (_) {
            prettyText = null;
            chips = [];
          }
        }
        entry = {
          href: urlObj.href,
          filename: filename,
          ext: ext,
          isJsonKind: isJsonKind,
          rawText: rawText,
          prettyText: prettyText,
          chips: chips,
          ambiguousJsonName: ambiguousName,
          bytes: buf.byteLength,
          sha256: sha256,
          lossy: decoded.lossy,
          blob: typeof Blob === "function" ? new Blob([buf], { type: "application/octet-stream" }) : null,
        };
        cacheSet(urlObj.href, entry);
      }

      if (myReqId !== activeReqId || !dialog.open) return;
      if (activeController === controller) activeController = null;

      current = Object.assign({}, entry, {
        mode: entry.isJsonKind && entry.ambiguousJsonName === null ? "pretty" : entry.ext === "csv" ? "table" : "raw",
        pages: 1,
      });

      // Bind Download to the exact raw Blob whose bytes produced the SHA-256 shown above.
      var blobBound = bindDownloadBlob(entry.blob);

      var sizeTxt = formatBytes(entry.bytes);
      // The SHA-256 is of the bytes read here. Download gives those same bytes only when it is bound
      // to their Blob (P3-N8); otherwise Download fetches the URL again and may get other bytes.
      var metaTxt = entry.sha256
        ? sizeTxt + "  |  SHA-256 " + entry.sha256 + downloadScopeText(blobBound, ko)
        : sizeTxt;
      if (entry.ambiguousJsonName !== null && entry.ambiguousJsonName !== undefined) {
        metaTxt += ko
          ? "  |  경고: 같은 이름의 JSON 멤버가 반복됩니다(" + JSON.stringify(entry.ambiguousJsonName) + "). 원문만 표시하며 요약과 정렬 보기는 만들지 않았습니다."
          : "  |  WARNING: a JSON member name is repeated (" + JSON.stringify(entry.ambiguousJsonName) + "). Only the raw text is shown; no summary or formatted view was derived.";
      }
      if (entry.lossy) {
        metaTxt += ko
          ? "  |  UTF-8이 아닌 바이트가 있어 미리보기와 복사는 대체 문자를 포함합니다." + (blobBound ? " 정확한 바이트는 내려받기로 받으십시오." : "")
          : "  |  Not valid UTF-8: the preview and Copy contain replacement characters." + (blobBound ? " Use Download for the exact bytes." : "");
      }
      els.meta.textContent = metaTxt;

      if (entry.chips && entry.chips.length > 0) {
        els.chips.innerHTML = entry.chips.map(function (c) {
          return '<span class="rav-chip"><span class="rav-chip-k">' + esc(c[0]) + '</span><span class="rav-chip-v">' + esc(c[1]) + "</span></span>";
        }).join("");
        els.chips.hidden = false;
      }

      renderContent();
    } catch (err) {
      if (myReqId !== activeReqId || !dialog.open) return;
      if (err && err.name === "AbortError") return;
      if (activeController === controller) activeController = null;
      current = null;
      els.meta.textContent = ko ? "불러오기 실패" : "Failed to load artifact";
      els.body.innerHTML = '<p class="rav-empty">' + esc(String(err && err.message ? err.message : err)) + "</p>";
    }
  }

  document.addEventListener("click", function (ev) {
    if (!ev.isTrusted || ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    if (location.origin === "null") return;
    var link = ev.target && ev.target.closest ? ev.target.closest("a[href]") : null;
    if (!link) return;
    if (link.closest("#riscon-artifact-viewer")) return;
    if (
      link.hasAttribute("data-run-input") ||
      link.hasAttribute("data-receipt") ||
      link.hasAttribute("data-receipt-open") ||
      link.hasAttribute("data-no-artifact-viewer")
    ) return;

    var url;
    try {
      url = new URL(link.href, location.href);
    } catch (_) {
      return;
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return;
    if (url.origin !== location.origin) return;
    if (!INSPECTABLE_RE.test(url.pathname)) return;

    ev.preventDefault();
    openArtifact(url, link);
  });
})();
