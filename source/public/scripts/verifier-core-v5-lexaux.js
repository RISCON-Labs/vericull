// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// ABI 500 lexer matchers and lookahead: the JavaScript port of native/vericull_v5_lexutil.inc and
// native/vericull_v5_lexidx.inc (same decisions byte for byte; vericull/core_v5_lexaux.py is the
// Python port). The nested-comment tables and the failed-quote-search memo make the classifier
// O(N); the ABI 402 lexer in verifier-core.js re-reads the buffer for the same
// answers and is neither imported nor modified.

export const VERICULL_LANG_AUTO = 0, VERICULL_LANG_C = 1, VERICULL_LANG_CPP = 2, VERICULL_LANG_RUST = 3, VERICULL_LANG_GO = 4;
export const VERICULL_LANG_TS_JS = 5, VERICULL_LANG_VERILOG = 6, VERICULL_LANG_TEXT = 7, VERICULL_LANG_PYTHON_HASH = 8;
const SINGLE_QUOTE_FOUND = -1;
const SINGLE_QUOTE_NONE = -2;
export const asciiBytes = (s) => Uint8Array.from(s, (ch) => ch.charCodeAt(0));
const CPP_RAW_PREFIXES = ['R"', 'LR"', 'uR"', 'UR"', 'u8R"'].map(asciiBytes);

export function isIdentByte(b) {
  return (b >= 97 && b <= 122) || (b >= 65 && b <= 90) || (b >= 48 && b <= 57) || b === 95;
}

function isAlnumByte(b) {
  return (b >= 97 && b <= 122) || (b >= 65 && b <= 90) || (b >= 48 && b <= 57);
}

// vc5_py_fstring_prefix: interpolated-string prefix of the quote at buf[i]: 0 = none, 1 = f or t (PEP 750), 2 = fr, rf,
// tr or rt (a raw one). The bytes just before the quote are active code spelling it (any case) and are a whole name:
// no identifier byte and no byte >= 0x80 precedes them. A prefix at offset 0, or at offset 3 just after the UTF-8 BOM,
// has no preceding identifier. bf, fb, bt, tb, ft and tf are not Python prefixes and give 0.
export function pyFstringPrefix(buf, kind, i) {
  const pfx = (p, lower) => kind[p] === 0 && (buf[p] | 0x20) === lower;
  const ft = (p) => pfx(p, 0x66) || pfx(p, 0x74);
  const two = i >= 2 && ((ft(i - 2) && pfx(i - 1, 0x72)) || (pfx(i - 2, 0x72) && ft(i - 1)));
  const n = two ? 2 : i >= 1 && ft(i - 1) ? 1 : 0;
  if (n === 0 || i === n || (i === n + 3 && pyBom(buf, i))) return n; // none; file start; or just after the BOM
  return isIdentByte(buf[i - n - 1]) || buf[i - n - 1] >= 0x80 ? 0 : n;
}

// vc5_py_bom: PYTHON_HASH: the UTF-8 byte order mark EF BB BF at offset 0 is an encoding mark, as in CPython's
// tokenizer, never identifier bytes. `avail` is the count of readable bytes from buf[0].
export function pyBom(buf, avail) {
  return avail >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
}

// kind[start..end) = value. A range outside the buffer is a lexer defect: refused, never clamped.
export function fillKind(kind, start, end, value) {
  if (!(start >= 0 && start <= end && end <= kind.length)) throw new Error("VC-R02 violation: lexer fill outside the buffer");
  kind.fill(value, start, end);
}

// True iff the byte sequence `seq` lies at buf[pos], wholly below `limit`.
export function bytesAt(buf, limit, pos, seq) {
  if (pos + seq.length > limit) return false;
  for (let m = 0; m < seq.length; m++) if (buf[pos + m] !== seq[m]) return false;
  return true;
}

// First index >= from at which the non-empty `seq` lies wholly below `limit`, or -1.
export function findBytes(buf, limit, from, seq) {
  for (let k = buf.indexOf(seq[0], from); k !== -1 && k + seq.length <= limit; k = buf.indexOf(seq[0], k + 1)) {
    if (bytesAt(buf, limit, k, seq)) return k;
  }
  return -1;
}

// Index after every `\` LF and `\` CR LF line splice that starts at pos.
export function skipLineSplices(buf, hlen, pos) {
  while (pos + 1 < hlen && buf[pos] === 0x5c) {
    if (buf[pos + 1] === 0x0a) pos += 2;
    else if (pos + 2 < hlen && buf[pos + 1] === 0x0d && buf[pos + 2] === 0x0a) pos += 3;
    else break;
  }
  return pos;
}

// Byte length of the ECMAScript line terminator at buf[k] (LF, CR, U+2028, U+2029), or 0.
export function jsLineTerminatorLen(buf, k, limit) {
  const b = buf[k];
  if (b === 0x0a || b === 0x0d) return 1;
  return b === 0xe2 && k + 2 < limit && buf[k + 1] === 0x80 && (buf[k + 2] === 0xa8 || buf[k + 2] === 0xa9) ? 3 : 0;
}

// AUTO grammar: does the block comment that would nest at a `/*` close again? The question is
// defined by a forward walk over (position, depth) that starts behind the `/*`:
//   depth >= 2: `/*` adds a level, `*/` removes one, any other byte is skipped;
//   depth == 1: a `//` line, a "..." string and a `...` literal are skipped whole, `/*` adds a
//               level, `*/` answers true; the end of the buffer answers false.
// Walking it again from every `/*` inside a comment is quadratic; one right-to-left pass gives,
// for every position p:
//   up[p]     where a walk that is at p with depth d >= 2 first has depth d - 1;
//   closes[p] 1 iff a walk that is at p with depth 1 answers true.
// Entry hlen is the end of the buffer and entry hlen + 1 the root, "the walk never gets there":
// up[root] === root and closes[root] === 0, so the root needs no special case. The answer for
// (start, depth) is closes[up applied depth - 1 times to start]. Identical in
// native/vericull_v5_lexidx.inc and vericull/core_v5_lexaux.py.
function buildNestedCloseIndex(buf, hlen) {
  const root = hlen + 1;
  const up = new Uint32Array(hlen + 2).fill(root);
  const closes = new Uint8Array(hlen + 2);
  let strEnd1 = hlen; // where the body of a "..." string that starts at p + 1 ends
  let strEnd2 = hlen; // the same for p + 2
  let newline1 = hlen; // first LF at or after p + 1 (hlen if none)
  let newline2 = hlen; // the same for p + 2
  let backtick1 = hlen; // first backtick at or after p + 1 (hlen if none)
  for (let p = hlen - 1; p >= 0; p--) {
    const b = buf[p];
    const has2 = p + 1 < hlen;
    const c = has2 ? buf[p + 1] : 0;
    const opens = b === 0x2f && has2 && c === 0x2a;
    const ends = b === 0x2a && has2 && c === 0x2f;
    const t = opens ? up[p + 2] : root; // where the comment that opens at p closes
    up[p] = opens ? up[t] : ends ? p + 2 : up[p + 1];
    let w;
    if (b === 0x2f && has2 && c === 0x2f) w = closes[newline2];
    else if (b === 0x22) w = closes[strEnd1];
    else if (b === 0x60) w = closes[backtick1 + 1]; // no backtick left: hlen + 1 is the root
    else if (opens) w = closes[t];
    else w = ends ? 1 : closes[p + 1];
    closes[p] = w;
    const strEnd0 = b === 0x5c && has2 ? strEnd2 : b === 0x22 || b === 0x0a ? p + 1 : strEnd1;
    strEnd2 = strEnd1;
    strEnd1 = strEnd0;
    newline2 = newline1;
    if (b === 0x0a) newline1 = p;
    if (b === 0x60) backtick1 = p;
  }
  return { up, closes };
}

// The lexer asks at a `/*` at i inside a block comment of depth e, that is for (i + 2, e + 1),
// and needs `up` applied e times to i + 2. Following `up` e times at every `/*` is quadratic in
// the nesting depth, so the lexer carries the chain along instead. Write A(c) for the list
// up[c], up[up[c]], ... . Three facts follow from the definition of `up`:
//   (a) c is neither a `/*` nor a `*/`:  A(c) = A(c + 1)
//   (b) `*/` at c:                        A(c) = [c + 2] + A(c + 2)
//   (c) `/*` at c:                        A(c + 2) = [up[c + 2]] + A(c)
// `lookahead.anc` is a stack that holds the first entries of A(c), nearest on top, for a cursor c
// that is the lexer position, or the lexer position + 1 while `lookahead.ahead` is set. The lexer
// keeps it current with at most one push or pop per `/*` and `*/` it passes, and the stack never
// holds fewer than e - 1 entries. So `up` applied e times to i + 2 is up[i + 2] for e === 1 and
// entry e - 1 from the top for e >= 2: by (c), A(i + 2) is up[i + 2] followed by A(i).
// `lookahead.ahead`: the lexer does not nest at a `/*` at i and goes on at i + 1, while the walk
// that defines `up` steps from i to i + 2. The stack then describes i + 2, one byte ahead of the
// lexer, until the lexer has read the `*` at i + 1 (nestedBlockClosed, or the lexer itself when
// that `*` ends nothing).
// `lookahead` is the per-buffer state { quoteStart, quoteStop, index, anc, ahead }: the index is
// built at the first `/*` inside a block comment and `anc` is empty outside a block comment.

// The lexer is at a `/*` at i inside a block comment of depth `depth` >= 1 (i + 2 <= hlen): the
// answer of the walk from (i + 2, depth + 1). Leaves the stack at i + 2; the lexer goes on there
// when the answer is true and at i + 1 when it is false.
export function nestedBlockCloses(buf, hlen, i, depth, lookahead) {
  if (depth < 1 || i + 2 > hlen) return false;
  if (lookahead.index === null) lookahead.index = buildNestedCloseIndex(buf, hlen);
  const { up, closes } = lookahead.index;
  const anc = lookahead.anc;
  const m = up[i + 2];
  let v = m;
  if (depth >= 2) {
    const need = depth - 1;
    if (anc.length >= need) v = anc[anc.length - need];
    else for (let s = 0; s < need && v !== hlen + 1; s++) v = up[v]; // no stack kept: one `up` step at a time
  }
  const answer = closes[v] !== 0;
  if (depth === 1) anc.length = 0; // at depth 1 nothing below the new entry is needed again
  anc.push(m);
  lookahead.ahead = !answer;
  return answer;
}

// The lexer consumed a comment end: the `*` at i and the `/` at j, with line splices in between
// when j > i + 1. `depth` is the block depth after it. The lexer goes on at j + 1.
export function nestedBlockClosed(buf, hlen, i, j, depth, lookahead) {
  const anc = lookahead.anc;
  if (depth === 0) { // the comment is over
    anc.length = 0;
    lookahead.ahead = false;
  } else if (j === i + 1 && !lookahead.ahead) { // `*/` at the cursor: (b)
    if (anc.length > 0) anc.pop();
  } else {
    // The stack describes j: the cursor was one ahead of a `*/` at i, or i .. j - 1 is a `*` and
    // line splices, which the walk steps over byte by byte (a).
    lookahead.ahead = false; // (a)
    if (lookahead.index !== null && j + 1 < hlen && buf[j + 1] === 0x2a) {
      anc.push(lookahead.index.up[j + 2]); // a `/*` at j that the lexer does not see: (c)
      lookahead.ahead = true;
    }
  }
}

// `r"`, `r#"`, `br"`, `cr#"` ...: { openLen, closer } (the closing quote and hashes), or null.
export function matchRustRawOpen(buf, hlen, i, langCode) {
  if (langCode !== VERICULL_LANG_AUTO && langCode !== VERICULL_LANG_RUST) return null;
  if (i > 0 && isIdentByte(buf[i - 1])) return null;
  let q;
  if (buf[i] === 0x72) q = i + 1;
  else if ((buf[i] === 0x62 || buf[i] === 0x63) && i + 1 < hlen && buf[i + 1] === 0x72) q = i + 2;
  else return null;
  let hashes = 0;
  while (hashes < 256 && q + hashes < hlen && buf[q + hashes] === 0x23) hashes++;
  if (!(q + hashes < hlen && buf[q + hashes] === 0x22)) return null;
  const closer = new Uint8Array(1 + hashes).fill(0x23);
  closer[0] = 0x22;
  return { openLen: q + hashes + 1 - i, closer };
}

// `R"delim(` with an optional L, u, U or u8 prefix: { openLen, closer } (`)delim"`), or null.
export function matchCppRawOpen(buf, hlen, i, langCode) {
  if (langCode !== VERICULL_LANG_AUTO && langCode !== VERICULL_LANG_CPP) return null;
  if (i > 0 && isIdentByte(buf[i - 1])) return null;
  const pre = CPP_RAW_PREFIXES.find((p) => bytesAt(buf, hlen, i, p)); // no two prefixes match at one position
  if (pre === undefined) return null;
  const dPos = i + pre.length;
  for (let dlen = 0; dlen <= 16 && dPos + dlen < hlen; dlen++) {
    const ch = buf[dPos + dlen];
    if (ch === 0x28) {
      const closer = new Uint8Array(dlen + 2).fill(0x22);
      closer[0] = 0x29;
      closer.set(buf.subarray(dPos, dPos + dlen), 1);
      return { openLen: pre.length + dlen + 1, closer };
    }
    if (ch === 0x29 || ch === 0x5c || ch === 0x22 || ch === 0x20 || ch === 0x09 || ch === 0x0d || ch === 0x0a) return null;
  }
  return null;
}

// Rust character literal opening at buf[i] (i + 1 < hlen): index of its closing quote, or -1.
function rustCharEnd(buf, hlen, i) {
  const c1 = buf[i + 1];
  if (c1 === 0x5c) {
    const limit = Math.min(hlen - 1, i + 14);
    if (i + 2 > limit) return -1;
    const esc = buf[i + 2];
    if (esc === 0x0a || esc === 0x0d) return -1;
    if (esc === 0x27 || esc === 0x5c || esc === 0x22) return i + 3 < hlen && buf[i + 3] === 0x27 ? i + 3 : -1;
    for (let k = i + 3; k <= limit; k++) {
      const ch = buf[k];
      if (ch === 0x27) return k;
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d || ch === 0x3b || ch === 0x2c) return -1;
    }
    return -1;
  }
  if (c1 === 0x27 || c1 === 0x0a || c1 === 0x0d) return -1;
  const ulen = c1 < 0x80 ? 1 : (c1 & 0xe0) === 0xc0 ? 2 : (c1 & 0xf0) === 0xe0 ? 3 : (c1 & 0xf8) === 0xf0 ? 4 : 0;
  return ulen > 0 && i + 1 + ulen < hlen && buf[i + 1 + ulen] === 0x27 ? i + 1 + ulen : -1;
}

// One step of the closing-quote search at k (k < hlen, buf[k] is neither LF nor CR). Returns the
// next position to go on, SINGLE_QUOTE_FOUND when buf[k] is the closing quote, or
// SINGLE_QUOTE_NONE when the search ends without one.
function singleQuoteSearchStep(buf, hlen, k, langCode) {
  if (buf[k] === 0x5c) {
    if (k + 1 >= hlen) return SINGLE_QUOTE_NONE;
    if (buf[k + 1] === 0x0d && k + 2 < hlen && buf[k + 2] === 0x0a) return langCode === VERICULL_LANG_GO ? SINGLE_QUOTE_NONE : k + 3;
    if (buf[k + 1] === 0x0a) return langCode === VERICULL_LANG_GO ? SINGLE_QUOTE_NONE : k + 2;
    return k + 2;
  }
  if (buf[k] === 0x27) {
    if (langCode === VERICULL_LANG_AUTO && k + 1 < hlen && isAlnumByte(buf[k + 1])) return SINGLE_QUOTE_NONE;
    return SINGLE_QUOTE_FOUND;
  }
  return k + 1;
}

// `lookahead.quoteStart` and `lookahead.quoteStop` describe the last closing-quote search that
// failed: it started behind the quote at quoteStart and stopped at quoteStop (a line end, the end
// of the buffer, a `\` it could not step over, or a quote that closes nothing). A quote strictly
// between the two has no closing quote either: the failed search did not stop at it, so it
// stepped over it as the byte behind a `\` and went on at the next byte, which is where the
// search for that quote begins. Without this every unmatched quote on a long line reads the rest
// of the line again. quoteStart === quoteStop until a search fails.
export function matchSingleQuoteEnd(buf, hlen, i, langCode, lookahead) {
  if (buf[i] !== 0x27 || i + 1 >= hlen) return -1;
  if (langCode === VERICULL_LANG_VERILOG) return -1;
  if (i > 0 && isIdentByte(buf[i - 1])) {
    const prev = buf[i - 1];
    const valid1 = (prev === 0x62 || prev === 0x4c || prev === 0x75 || prev === 0x55) && (i === 1 || !isIdentByte(buf[i - 2]));
    const validU8 = prev === 0x38 && i >= 2 && buf[i - 2] === 0x75 && (i === 2 || !isIdentByte(buf[i - 3]));
    if (!valid1 && !validU8) return -1;
  }
  if (langCode === VERICULL_LANG_RUST) return rustCharEnd(buf, hlen, i);
  if (langCode === VERICULL_LANG_AUTO && i > 0 && (buf[i - 1] === 0x26 || buf[i - 1] === 0x3c)) {
    const c1 = buf[i + 1];
    const isOneChar = c1 !== 0x27 && c1 !== 0x5c && c1 !== 0x0a && c1 !== 0x0d && i + 2 < hlen && buf[i + 2] === 0x27;
    if (!isOneChar && ((c1 >= 97 && c1 <= 122) || (c1 >= 65 && c1 <= 90) || c1 === 95)) return -1;
  }

  if (i > lookahead.quoteStart && i < lookahead.quoteStop) return -1;
  let k = i + 1;
  while (k < hlen && buf[k] !== 0x0a && buf[k] !== 0x0d) {
    const next = singleQuoteSearchStep(buf, hlen, k, langCode);
    if (next === SINGLE_QUOTE_FOUND) return k;
    if (next === SINGLE_QUOTE_NONE) break;
    k = next;
  }
  lookahead.quoteStart = i;
  lookahead.quoteStop = k;
  return -1;
}

// Doubt overlay (v5.0.1): the port of vc5_doubt_pass and its helpers in native/vericull_v5_lexaux.inc. The classifier
// is a lexer, not a parser. Where a source holds a construct it cannot classify, the bytes whose class may be wrong
// are "in doubt", and the sweep holds a claim whose needle touches them (lexer_ambiguous) instead of deciding it.
const JS_EXPR_WORDS = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do",
  "else", "yield", "await", "default"]);

const jsIdentish = (b) => isIdentByte(b) || b === 0x24 || b >= 0x80;

function jsExprWord(buf, s, e) {
  if (e - s > 10) return false;
  let w = "";
  for (let k = s; k < e; k++) w += String.fromCharCode(buf[k]);
  return JS_EXPR_WORDS.has(w);
}

// vc5_js_regex_candidate at the code slash buf[i]: [0, 0] none can open here; [1, end] one may and both readings lex
// what follows its closing slash alike; [2, end] one may and the readings differ.
function jsRegexCandidate(buf, hlen, i, steps) {
  let inClass = false, risky = false, esc = false;
  for (let k = i + 1; k < hlen; k++) {
    const b = buf[k];
    steps.value++;
    if (jsLineTerminatorLen(buf, k, hlen) !== 0) return [0, 0];
    if (b === 0x27 || b === 0x22 || b === 0x60 || (b === 0x2f && k + 1 < hlen && (buf[k + 1] === 0x2f || buf[k + 1] === 0x2a))) risky = true;
    if (esc) esc = false;
    else if (b === 0x5c) esc = true;
    else if (b === 0x5b) inClass = true;
    else if (b === 0x5d) inClass = false;
    else if (b === 0x2f && !inClass) return [risky ? 2 : 1, k];
  }
  return [0, 0];
}

// vc5_js_doubt_end: the LF or CR that ends the line of i when the rest of the line cannot carry a token over the
// break under any reading (no backtick, `/*`, `<`, U+2028 / U+2029, or backslash before the break), else hlen.
function jsDoubtEnd(buf, hlen, i) {
  let k = i;
  while (k < hlen && buf[k] !== 0x0a && buf[k] !== 0x0d) {
    if (buf[k] === 0x60 || buf[k] === 0x3c || jsLineTerminatorLen(buf, k, hlen) === 3) return hlen;
    if (buf[k] === 0x2f && k + 1 < hlen && buf[k + 1] === 0x2a) return hlen;
    k++;
  }
  return k > i && buf[k - 1] === 0x5c ? hlen : k;
}

// vc5_js_jsx_opener: the `<` at buf[i] may open a JSX element or fragment: a name start or `>` follows it, directly
// when `tight`, else also behind blanks and line breaks.
function jsJsxOpener(buf, hlen, i, tight) {
  let k = i + 1;
  if (!tight) while (k < hlen && (buf[k] === 0x20 || buf[k] === 0x09 || buf[k] === 0x0a || buf[k] === 0x0d)) k++;
  return k < hlen && (buf[k] === 0x3e || (jsIdentish(buf[k]) && !(buf[k] >= 0x30 && buf[k] <= 0x39)));
}

// vc5_doubt_pass: { marks, doubtFrom }. marks[p] === 1 for the bytes of bounded doubts; every byte at or behind
// doubtFrom is in doubt (hlen when there is none). AUTO: every byte. C, C++: a trigraph spelling a backslash or a
// caret. C, C++, Go, TS/JS: a single quote directly behind an identifier byte that the lexer left as code (C and C++
// digit separators excepted). TS/JS: a regular-expression candidate and a JSX opener.
export function doubtPass(buf, kind, hlen, lang) {
  const marks = new Uint8Array(hlen);
  if (lang === VERICULL_LANG_AUTO) return { marks, doubtFrom: 0 };
  const cLike = lang === VERICULL_LANG_C || lang === VERICULL_LANG_CPP;
  const js = lang === VERICULL_LANG_TS_JS;
  if (!cLike && !js && lang !== VERICULL_LANG_GO) return { marks, doubtFrom: hlen };
  const budget = 8 * hlen + 64;
  const steps = { value: 0 };
  let lastB = 0; // with last === 0: the punctuation byte in front (0 = none)
  let last = 0, wordS = 0, wordE = 0; // last: 0 = an expression may start, 1 = an operand ended, 2 = a word buf[wordS..wordE)
  for (let p = 0; p < hlen; p++) {
    const b = buf[p], k = kind[p];
    if (cLike && b === 0x3f && p + 2 < hlen && buf[p + 1] === 0x3f && (buf[p + 2] === 0x2f || buf[p + 2] === 0x27)) return { marks, doubtFrom: p };
    if (k === 1) continue;
    if (k !== 0) { last = 1; continue; }
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d || b === 0x0c || b === 0x0b) continue;
    const expr = last === 0 || (last === 2 && jsExprWord(buf, wordS, wordE));
    let stop = p; // > p: a doubt opens at p and runs to stop
    if (b === 0x27 && p > 0 && isIdentByte(buf[p - 1])) {
      let s = p;
      while (s > 0 && isIdentByte(buf[s - 1])) s--;
      const separator = cLike && buf[s] >= 0x30 && buf[s] <= 0x39 && p + 1 < hlen && isAlnumByte(buf[p + 1]);
      if (!separator) stop = js ? jsDoubtEnd(buf, hlen, p) : hlen;
    } else if (js && b === 0x2f && expr) {
      if (steps.value > budget) return { marks, doubtFrom: p };
      const [r, e] = jsRegexCandidate(buf, hlen, p, steps);
      if (r === 1) marks.fill(1, p, e + 1);
      else if (r === 2) stop = jsDoubtEnd(buf, hlen, p);
    } else if (js && b === 0x3c && expr && !(last === 0 && lastB === 0x3c) &&
        jsJsxOpener(buf, hlen, p, last === 0 && (lastB === 0x29 || lastB === 0x2b || lastB === 0x2d))) {
      return { marks, doubtFrom: p }; // behind `<` it is a shift; behind `)`, `+` or `-` a comparison may follow blanks
    }
    if (stop > p) {
      if (stop === hlen) return { marks, doubtFrom: p };
      marks.fill(1, p, stop);
      p = stop - 1; // the loop goes on at the line break
      last = 0;
      lastB = 0;
    } else if (jsIdentish(b)) {
      if (last !== 2 || wordE !== p) wordS = p;
      wordE = p + 1;
      last = 2;
    } else {
      last = b === 0x5d ? 1 : 0;
      lastB = b;
    }
  }
  return { marks, doubtFrom: hlen };
}
