// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// ABI 500 lexical byte classifier (grammars 0..8): the JavaScript port of
// native/vericull_v5_lex.inc + vericull_v5_lexaux.inc (vericull/core_v5_lex.py is the Python
// port). Grammars 0..7 classify every byte exactly as ABI 402 does, in O(N) through
// verifier-core-v5-lexaux.js; grammar 8 is PYTHON_HASH. verifier-core.js is not imported.
import {
  VERICULL_LANG_AUTO as AUTO, VERICULL_LANG_C as C, VERICULL_LANG_CPP as CPP, VERICULL_LANG_GO as GO,
  VERICULL_LANG_PYTHON_HASH as PYTHON_HASH, VERICULL_LANG_RUST as RUST, VERICULL_LANG_TEXT as TEXT,
  VERICULL_LANG_TS_JS as TS_JS, VERICULL_LANG_VERILOG as VERILOG, asciiBytes, bytesAt, doubtPass, fillKind, findBytes,
  isIdentByte, jsLineTerminatorLen, matchCppRawOpen, matchRustRawOpen, matchSingleQuoteEnd, nestedBlockClosed,
  nestedBlockCloses, pyBom, pyFstringPrefix, skipLineSplices,
} from "./verifier-core-v5-lexaux.js";

const VERICULL_V5_MAX_HAYSTACK_LEN = 67108864; // 64 MiB, include/vericull_core_v5.h
const VERILOG_DIRECTIVES = ["define", "ifdef", "ifndef", "elsif", "else", "endif", "include", "timescale", "undef", "resetall",
  "default_nettype"].map(asciiBytes);
const BLOCK_END = asciiBytes("*/");
const decoder = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });

// Escape at buf[k] == `\` (k + 1 < limit): `\` CR LF is 3 bytes, `\` U+2028 / U+2029 4 under ECMAScript rules, else 2.
function escapeLen(buf, k, limit, jsMode) {
  if (buf[k + 1] === 0x0d && k + 2 < limit && buf[k + 2] === 0x0a) return 3;
  return jsMode && jsLineTerminatorLen(buf, k + 1, limit) === 3 ? 4 : 2;
}

function matchBacktickEnd(buf, hlen, i, lang) {
  if (buf[i] !== 0x60 || lang === C || lang === CPP || lang === RUST || lang === VERILOG) return -1;
  if (lang === AUTO) {
    for (const kw of VERILOG_DIRECTIVES) { // a Verilog compiler directive is not a literal
      const end = i + 1 + kw.length;
      if (bytesAt(buf, hlen, i + 1, kw) && (end === hlen || !isIdentByte(buf[end]))) return -1;
    }
  }
  let k = i + 1;
  while (k < hlen && buf[k] !== 0x60) k += lang === TS_JS && buf[k] === 0x5c && k + 1 < hlen ? 2 : 1;
  if (k < hlen) return k;
  return (lang === GO || lang === TS_JS) && hlen > 0 ? hlen - 1 : -1;
}

// One JS/TS template literal opening at buf[start] == '`' over bytes start+1..limit-1: text is
// literal (2); each `${ ... }` is a JS expression (code 3, quoted strings 2, comments 1, nested
// templates in TS/JS mode) in which a `/` that opens no comment may be a regex and sets
// amb.value. Returns the index of the closing backtick, or limit - 1 when unterminated.
function lexJsTemplate(buf, start, limit, kind, tsMode, amb) {
  kind[start] = 2;
  const stack = [0]; // 0 = template text; n > 0 = substitution expression at brace depth n
  let k = start + 1;
  while (k < limit) {
    const b = buf[k];
    const top = stack[stack.length - 1];
    if (top === 0) {
      if (tsMode && b === 0x5c) { // `\` escape inside template text
        fillKind(kind, k, Math.min(k + 2, limit), 2);
        k += 2;
      } else if (b === 0x60) { // closing backtick
        kind[k] = 2;
        stack.pop();
        if (stack.length === 0) return k;
        k++;
      } else if (b === 0x24 && k + 1 < limit && buf[k + 1] === 0x7b) { // "${"
        fillKind(kind, k, k + 2, 3);
        stack.push(1);
        k += 2;
      } else kind[k++] = 2;
    } else if (b === 0x22 || b === 0x27) { // quoted string inside a substitution
      let j = k + 1;
      while (j < limit && buf[j] !== b && buf[j] !== 0x0a && buf[j] !== 0x0d) {
        j += buf[j] === 0x5c && j + 1 < limit ? escapeLen(buf, j, limit, true) : 1;
      }
      if (j < limit && buf[j] === b) j++; // an unterminated string ends before the line break
      fillKind(kind, k, j, 2);
      k = j;
    } else if (b === 0x2f && k + 1 < limit && buf[k + 1] === 0x2f) { // `//` ends before a line terminator
      while (k < limit && jsLineTerminatorLen(buf, k, limit) === 0) kind[k++] = 1;
    } else if (b === 0x2f && k + 1 < limit && buf[k + 1] === 0x2a) { // block comment, to its end or to limit
      const close = findBytes(buf, limit, k + 2, BLOCK_END);
      const end = close < 0 ? limit : close + 2;
      fillKind(kind, k, end, 1);
      k = end;
    } else if (b === 0x60 && tsMode) { // nested template literal
      kind[k++] = 2;
      stack.push(0);
    } else {
      if (b === 0x2f) amb.value = true; // regex or division: not classifiable without a parser
      kind[k++] = 3;
      if (b === 0x7b) stack[stack.length - 1] = top + 1;
      else if (b === 0x7d && top === 1) stack.pop();
      else if (b === 0x7d) stack[stack.length - 1] = top - 1;
    }
  }
  return limit - 1;
}

// PYTHON_HASH string literal opening at buf[i] (a quote byte): marks it literal, returns the index after it. A
// backslash consumes the next byte (the next two for CR LF). A triple-quoted literal runs to its closing triple (or
// the end of the buffer); a single-quoted one ends at its quote or before an unescaped LF or CR, then lexed as code.
// `fmode` is pyFstringPrefix(). In an f- or t-string (fmode !== 0) a `{` that is not doubled opens a replacement
// field (unparsed code): the buffer is ambiguous. A backslash does not escape a brace there: before `{` it is
// consumed alone and the brace is examined. In a non-raw one (fmode === 1) `\N{` opens a named character escape,
// as in CPython's tokenizer: its three bytes are consumed, so that brace opens no field; the name and its `}` are
// then ordinary literal bytes (a `{` or a backslash inside the name is examined).
function lexPyString(buf, hlen, i, kind, fmode, amb) {
  const q = buf[i];
  const fstring = fmode !== 0;
  const n = i + 2 < hlen && buf[i + 1] === q && buf[i + 2] === q ? 3 : 1; // length of the quote
  const closes = (p) => buf[p] === q && (n === 1 || (p + 2 < hlen && buf[p + 1] === q && buf[p + 2] === q));
  let k = i + n;
  while (k < hlen && !closes(k) && !(n === 1 && (buf[k] === 0x0a || buf[k] === 0x0d))) {
    if (buf[k] === 0x5c && k + 1 < hlen && !(fstring && buf[k + 1] === 0x7b)) {
      const crlf = buf[k + 1] === 0x0d && k + 2 < hlen && buf[k + 2] === 0x0a;
      const named = fmode === 1 && buf[k + 1] === 0x4e && k + 2 < hlen && buf[k + 2] === 0x7b;
      k += crlf || named ? 3 : 2;
    } else if (fstring && buf[k] === 0x7b && k + 1 < hlen && buf[k + 1] === 0x7b) k += 2; // a literal brace
    else {
      if (fstring && buf[k] === 0x7b) amb.value = true;
      k++;
    }
  }
  const end = k < hlen && closes(k) ? k + n : k;
  fillKind(kind, i, end, 2);
  return end;
}

// One token of a source grammar (0..6) in code state at buf[i]: returns the index after it and
// sets tok.state to the next lexer state; the index is i when buf[i] is a plain code byte. A Rust
// or C++ raw string is consumed whole: to its first closing sequence, or the end of the buffer.
function lexCode(buf, hlen, i, lang, kind, amb, lookahead, tok) {
  const b = buf[i];
  tok.state = 0;
  if (lang === VERILOG && b === 0x5c) { // IEEE 1364 escaped identifier: to the next white space, code
    let j = i + 1;
    while (j < hlen && buf[j] !== 0x20 && buf[j] !== 0x09 && buf[j] !== 0x0a && buf[j] !== 0x0d && buf[j] !== 0x0c && buf[j] !== 0x0b) j++;
    return j;
  }
  if (b === 0x2f) {
    const j = lang === AUTO || lang === C || lang === CPP ? skipLineSplices(buf, hlen, i + 1) : i + 1;
    if (j < hlen && (buf[j] === 0x2f || buf[j] === 0x2a)) {
      fillKind(kind, i, j + 1, 1);
      tok.state = buf[j] === 0x2f ? 1 : 2;
      return j + 1;
    }
  }
  const raw = matchRustRawOpen(buf, hlen, i, lang) ?? matchCppRawOpen(buf, hlen, i, lang);
  if (raw === null && b === 0x22) {
    kind[i] = 2;
    tok.state = 3;
    return i + 1;
  }
  if (raw === null && b === 0x60 && lang === TS_JS) return lexJsTemplate(buf, i, hlen, kind, true, amb) + 1; // nested `${...}` lexing
  let end = -1; // index of the last byte of a literal that opens at i
  if (raw !== null) {
    const close = findBytes(buf, hlen, i + raw.openLen, raw.closer);
    end = (close < 0 ? hlen : close + raw.closer.length) - 1;
  } else if (b === 0x27) {
    end = matchSingleQuoteEnd(buf, hlen, i, lang, lookahead);
  } else if (b === 0x60) {
    end = matchBacktickEnd(buf, hlen, i, lang);
  }
  if (end < 0) return i;
  fillKind(kind, i, end + 1, 2);
  // Polyglot: the first backtick closes the literal (maybe a Go raw string); substitutions are lexed as JS.
  if (b === 0x60 && lang === AUTO) lexJsTemplate(buf, i, end, kind, false, amb);
  return end + 1;
}

// vc5_classify_lexical_bytes: { inactivePrefix, literalPrefix, activeCodeText, lexStats, lexerAmbiguous, doubtPrefix } for a
// trusted grammar 0..8. Byte kinds: 0 = active code, 1 = comment (masked), 2 = string/char literal, 3 = `${...}`
// interpolation in a template literal (literal in the statistics, code when deciding whether a match is literal-only).
export function classifyV5BytesImpl(buf, lang) {
  if (!(buf instanceof Uint8Array) || !Number.isInteger(lang) || lang < 0 || lang > PYTHON_HASH) {
    throw new Error("VC-R02 violation: classifyV5Bytes needs UTF-8 bytes and a grammar code 0..8");
  }
  const hlen = buf.length;
  if (hlen > VERICULL_V5_MAX_HAYSTACK_LEN) { // before any allocation, as vc5_classify_lexical_bytes
    throw new Error(`VC-R02 / VERICULL_V5_E_LENGTH: source byte length is ${hlen}, above the ABI 500 limit ${VERICULL_V5_MAX_HAYSTACK_LEN}`);
  }
  const kind = new Uint8Array(hlen);
  let lexState = 0; // 0=CODE 1=LINE_COMMENT 2=BLOCK_COMMENT 3=DOUBLE_STR (raw strings: see lexCode)
  let blockDepth = 0, braceDepth = 0, maxBraceDepth = 0;
  const cSplice = lang === AUTO || lang === C || lang === CPP;
  const jsMode = lang === TS_JS; // ECMAScript line terminators
  let textNoClose = false; // TEXT: no terminator exists after the last failed search
  const amb = { value: false };
  const lookahead = { quoteStart: 0, quoteStop: 0, index: null, anc: [], ahead: false }; // see verifier-core-v5-lexaux.js
  const tok = { state: 0 };
  let i = 0;
  while (i < hlen) {
    const b = buf[i];
    if (lexState === 0) {
      let j = i;
      if (lang === TEXT) { // records and logs: only a terminated block note is masked
        if (b === 0x2f && i + 1 < hlen && buf[i + 1] === 0x2a && !textNoClose) {
          const close = findBytes(buf, hlen, i + 2, BLOCK_END);
          textNoClose = close < 0;
          j = close < 0 ? i : close + 2;
          fillKind(kind, i, j, 1);
        }
      } else if (lang === PYTHON_HASH) {
        if (i === 0 && pyBom(buf, hlen)) j = 3; // UTF-8 BOM: three kind-0 bytes that open no token; every offset is kept
        else if (b === 0x23) { // `#` comment: up to, not including, the LF or CR
          while (j < hlen && buf[j] !== 0x0a && buf[j] !== 0x0d) j++;
          fillKind(kind, i, j, 1);
        } else if (b === 0x22 || b === 0x27) j = lexPyString(buf, hlen, i, kind, pyFstringPrefix(buf, kind, i), amb);
      } else {
        j = lexCode(buf, hlen, i, lang, kind, amb, lookahead, tok);
        lexState = tok.state;
        blockDepth = 1; // read in state 2 only, which a `/*` in code enters at depth 1
      }
      if (j === i) { // a plain code byte
        if (b === 0x7b) maxBraceDepth = Math.max(maxBraceDepth, ++braceDepth);
        else if (b === 0x7d && braceDepth > 0) braceDepth--;
        j = i + 1;
      }
      i = j;
    } else if (lexState === 1) {
      const j = cSplice && b === 0x5c ? skipLineSplices(buf, hlen, i) : i;
      if (j > i) { // a spliced line continues the comment
        fillKind(kind, i, j, 1);
        i = j;
      } else if (b === 0x0a) {
        lexState = 0;
        i++;
      } else if (jsMode && jsLineTerminatorLen(buf, i, hlen) !== 0) {
        lexState = 0; // CR, U+2028, U+2029 end a TS/JS line comment; relexed as code
      } else kind[i++] = 1;
    } else if (lexState === 2) {
      const j = b !== 0x2a ? hlen : cSplice ? skipLineSplices(buf, hlen, i + 1) : i + 1;
      if (j < hlen && buf[j] === 0x2f) {
        fillKind(kind, i, j + 1, 1);
        if (blockDepth > 0) blockDepth--;
        if (blockDepth === 0) lexState = 0;
        if (lang === AUTO) nestedBlockClosed(buf, hlen, i, j, blockDepth, lookahead);
        i = j + 1;
      } else if (b === 0x2f && i + 1 < hlen && buf[i + 1] === 0x2a &&
          (lang === RUST || (lang === AUTO && nestedBlockCloses(buf, hlen, i, blockDepth, lookahead)))) {
        fillKind(kind, i, i + 2, 1);
        blockDepth++;
        i += 2;
      } else {
        if (b === 0x2a) lookahead.ahead = false; // this `*` ends nothing: the stack describes i + 1, the next byte
        kind[i++] = 1;
      }
    } else if (b === 0x5c && i + 1 < hlen) { // state 3: an escape inside a "..." string
      const esc = escapeLen(buf, i, hlen, jsMode);
      fillKind(kind, i, i + esc, 2);
      i += esc;
    } else {
      if (b === 0x22 || (b === 0x0a && lang !== RUST) || (b === 0x0d && jsMode)) lexState = 0;
      kind[i++] = 2;
    }
  }

  const { marks, doubtFrom } = doubtPass(buf, kind, hlen, lang); // bytes whose class is in doubt (v5.0.1)
  const inactivePrefix = new Uint32Array(hlen + 1);
  const literalPrefix = new Uint32Array(hlen + 1);
  const doubtPrefix = new Uint32Array(hlen + 1);
  const active = new Uint8Array(buf); // a copy: the caller's bytes are never written
  let codeBytes = 0, newlines = 0;
  const crBreaks = lang === PYTHON_HASH; // Python: LF, CR LF and a CR that no LF follows each end one physical line
  for (let p = 0; p < hlen; p++) {
    const k = kind[p];
    if (buf[p] === 0x0a || (crBreaks && buf[p] === 0x0d && (p + 1 >= hlen || buf[p + 1] !== 0x0a))) newlines++;
    if (k === 0) codeBytes++;
    else active[p] = 0x20;
    inactivePrefix[p + 1] = inactivePrefix[p] + (k === 1 ? 1 : 0);
    literalPrefix[p + 1] = literalPrefix[p] + (k === 2 ? 1 : 0);
    doubtPrefix[p + 1] = doubtPrefix[p] + (p >= doubtFrom || marks[p] === 1 ? 1 : 0);
  }
  const lexStats = {
    total_bytes: hlen, code_bytes: codeBytes, comment_bytes: inactivePrefix[hlen],
    literal_bytes: hlen - codeBytes - inactivePrefix[hlen], line_count: hlen === 0 ? 0 : 1 + newlines,
    max_brace_depth: maxBraceDepth,
  };
  return { inactivePrefix, literalPrefix, activeCodeText: decoder.decode(active), lexStats, lexerAmbiguous: amb.value, doubtPrefix };
}
