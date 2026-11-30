# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""ABI 500 claim sweep: the pure-Python port of `vc5_sweep_impl` (native/vericull_v5_ac.inc) and
its byte classifier. The lexer for grammars 0..8 is the linear-time port in
vericull/core_v5_lex.py; the ABI 402 lexer of core.py is not called. Re-exported by
vericull/core_v5_adjudicate.py; identical to `sweepNeedlesV5` in verifier-core-v5.js."""

from __future__ import annotations

import math
from typing import Any

from . import core as K
from . import core_v5 as V
from . import core_v5_lex

_CHUNK = 65536  # code points measured per step by encode_utf8_bounded
# ECMAScript `String.prototype.trim()` white space (WhiteSpace + LineTerminator), listed
# explicitly so the rule does not depend on a runtime's Unicode tables.
_JS_WS = frozenset("\t\n\x0b\x0c\r \xa0\u1680\u2028\u2029\u202f\u205f\u3000\ufeff") | {chr(c) for c in range(0x2000, 0x200B)}
_PY_ONLY_WS = frozenset("\x1c\x1d\x1e\x1f\x85")  # white space to Python `str.strip()`, not to ECMAScript
_FEATURE_NORM = {  # v5_norm_feature_text: Python-only white space, ECMAScript-only white space, folds onto ASCII i, s, k
    **dict.fromkeys((0x1C, 0x1D, 0x1E, 0x1F, 0x85), "\x7f"), 0xFEFF: " ",
    **dict.fromkeys((0x130, 0x131, 0x17F, 0x212A), "\ufffd"),
}
_ASCII_LOWER = {c: c + 32 for c in range(0x41, 0x5B)}
_RECORD_TEXT_FIELDS = ("case_id", "file_path", "vuln_class", "source_snippet")
_FEATURE_TEXT_FIELDS = ("severity", "sanitizer_log", "witness_log", "response", "analysis_text")
PY_LANG_NAMES = frozenset(("python", "py", "python_hash"))
SOURCE_LANG_NAMES = frozenset((
    "auto", "c", "cpp", "c++", "cxx", "cc", "rust", "rs", "go", "golang", "ts", "tsx", "js", "jsx", "mjs", "cjs",
    "typescript", "javascript", "verilog", "sv", "systemverilog",
))


def _too_long(what: str, got: int, cap: int) -> ValueError:
    return ValueError(f"VC-R02 / VERICULL_V5_E_LENGTH: {what} is {got}, above the ABI 500 limit {cap}")


def _integral(x: Any) -> int | None:
    """`x` as an int when it is an integer or a finite integral float; None for a boolean and for
    everything else. The float case is the JSON wire rule: JSON `8.0` / `1.0` is the number 8 / 1
    to `JSON.parse` and the float 8.0 / 1.0 to `json.loads`, and both must mean the same integer
    (`language: 8.0`, `cwe_id: 1.0`, a `token_hashes_hex` element `1.0`). A fraction is never
    truncated. For `token_hashes_hex` the caller (`_catalog_tokens`) additionally bounds a number
    to 0..2^53-1; the direct-API rule is the same domain (int or finite integral float, never bool)."""
    if isinstance(x, bool):
        return None
    if isinstance(x, float) and math.isfinite(x) and x.is_integer():
        return int(x)
    return x if isinstance(x, int) else None


_FP_PROBE = [1.0, 2.0**-53, -1.0, -2.0**-53, 1.0 + 2.0**-52, 2.0**-53 + 2.0**-100]  # a list: never constant-folded


def fp_is_tonearest_500() -> bool:
    """True iff binary64 addition currently rounds to nearest, ties to even (the mode every ABI
    500 routine assumes). The sums are computed at call time from `_FP_PROBE`: a tie that must
    fall to even on both signs, and a sum just above a tie that must round away on both signs;
    upward, downward and toward-zero rounding each fail at least one of the four."""
    p = _FP_PROBE
    return ((p[0] + p[1]) == 1.0 and (p[2] + p[3]) == -1.0 and (p[4] + p[5]) == (1.0 + 2.0**-51)
            and (-p[4] - p[5]) == -(1.0 + 2.0**-51))


_LEN_SLICE = 16384  # code points per measured slice: at most 64 KiB as a str and 64 KiB encoded
NON_JSON = "VC-R02 violation: non-JSON object is not permitted"
MAX_JSON_DEPTH = 128


def utf8_byte_len_bounded(text: str, what: str, cap: int = V.VERICULL_V5_MAX_HAYSTACK_LEN, used: int = 0) -> int:
    """`len(core.utf8_bytes(text))` without calling `.encode()` or allocating any `bytes` object:
    an ASCII text is its own length; any non-ASCII text is measured by code-point UTF-8 widths
    (<=0x7F: 1, <=0x7FF: 2, <=0xFFFF including surrogates mapped to U+FFFD: 3, >0xFFFF: 4) in
    bounded slices. Raises VERICULL_V5_E_LENGTH the instant `used` plus the running total exceeds
    `cap`."""
    if type(text) is not str:
        raise ValueError(f"VC-R02 violation: {what} needs a string")
    n = len(text)
    if used + n > cap:
        raise _too_long(what, used + n, cap)
    if text.isascii():
        return n
    total = used
    for i in range(0, n, _LEN_SLICE):
        chunk = text[i : i + _LEN_SLICE]
        if chunk.isascii():
            total += len(chunk)
        else:
            for ch in chunk:
                cp = ord(ch)
                total += 1 if cp < 0x80 else (2 if cp < 0x800 else (3 if cp < 0x10000 else 4))
        if total > cap:
            raise _too_long(what, total, cap)
    return total - used


MAX_JSON_NODES = 2_300_000  # default budget of JSON values in one snapshot: 65536 catalog items of 35 values
MAX_JSON_LIST_LEN = V.VERICULL_V5_MAX_CATALOG_ITEMS  # default cap on the length of one list
MAX_JSON_DICT_KEYS = 4096  # default cap on the keys of one object
MAX_JSON_TEXT_BYTES = V.VERICULL_V5_MAX_HAYSTACK_LEN  # default budget of expanded UTF-8 key + string bytes (64 MiB)
MAX_ITEM_TOKENS = 32  # uint64_t tokens[32] of vericull_v5_pattern_item_t
SNAP_TREE_KEYS = frozenset(("si", "sc", "lc", "rc", "bw"))
CTX_MODEL, CTX_TREES, CTX_TREE = 1, 2, 3  # a container known to be a router model, its `trees`, one tree


def _is_leaf(item: Any) -> bool:
    kind = type(item)  # identity only: a metaclass __eq__ or __hash__ never runs
    return item is None or kind is bool or kind is int or kind is float or kind is str


def _charge_text(text: str, used: list[int], max_bytes: int, what: str) -> None:
    """Add exact UTF-8 byte length of `text` to `used[1]`, refusing before crossing `max_bytes`."""
    used[1] += utf8_byte_len_bounded(text, f"{what} text byte length", max_bytes, used[1])


def _short_key(key: str) -> str:
    return key if len(key) <= 32 else f"{key[:32]}..."


def snap_container(val: Any, depth: int, used: list[int], lim: tuple[int, int, int, int], what: str,
                   ctx: int = 0, list_cap: int | None = None) -> Any:
    """The fresh copy of one dict or list (or subclass) for `snapshot_json`. Its size is read from
    the built-in storage and checked against its cap, and added to the running node count `used[0]`
    against the budget, before any element is read or copied; every key and string leaf charges its
    expanded UTF-8 byte length against `used[1] <= max_bytes` so a shared-string reference cannot
    amplify serialization memory before hashing. `what` stays a fixed root label during recursion
    (never concatenating ancestor keys into nested paths, preventing O(depth * key_len) memory
    amplification). `lim` is `(max_nodes, max_list_len, max_dict_keys, max_text_bytes)`; `list_cap`
    narrows the list cap for this container only. Field caps that hold wherever the field appears:
    `trees` of a router model (an object with `base_score_logit`) at most 256, the five arrays of
    one of its trees at most 32, `token_hashes_hex` at most 32."""
    kind = type(val)
    if depth > MAX_JSON_DEPTH:
        raise ValueError(f"VC-R02 violation: input is nested deeper than {MAX_JSON_DEPTH} levels")
    max_nodes, max_list, max_keys, max_bytes = lim
    if issubclass(kind, dict):
        n, cap, unit = dict.__len__(val), max_keys, "key count"
    elif issubclass(kind, list):
        n, cap, unit = list.__len__(val), (max_list if list_cap is None else min(max_list, list_cap)), "length"
    else:
        raise ValueError(NON_JSON)
    if n > cap:
        raise _too_long(f"{what} {unit}", n, cap)
    used[0] += n
    if used[0] > max_nodes:
        raise _too_long("JSON node count", used[0], max_nodes)
    if issubclass(kind, list):
        sub_ctx = CTX_TREE if ctx == CTX_TREES else 0
        out_list = []
        for item in list.copy(val):
            if _is_leaf(item):
                if type(item) is str:
                    _charge_text(item, used, max_bytes, what)
                out_list.append(item)
            else:
                out_list.append(snap_container(item, depth + 1, used, lim, what, sub_ctx))
        return out_list
    items = list(dict.items(val))  # not dict.copy: it calls an overridden keys()/__getitem__
    if any(type(key) is not str for key, _ in items):
        raise ValueError(NON_JSON)
    is_model = ctx == CTX_MODEL or (ctx == 0 and any(key == "base_score_logit" for key, _ in items))
    out = {}
    for key, item in items:
        _charge_text(key, used, max_bytes, what)
        if _is_leaf(item):
            if type(item) is str:
                _charge_text(item, used, max_bytes, what)
            out[key] = item
        elif is_model and key == "trees":
            out[key] = snap_container(item, depth + 1, used, lim, "model.trees", CTX_TREES, V.VERICULL_V5_MAX_TREES)
        else:
            cap = K.VERICULL_MAX_NODES if (ctx == CTX_TREE and key in SNAP_TREE_KEYS) else (
                MAX_ITEM_TOKENS if key == "token_hashes_hex" else None)
            child_label = what if cap is None else (f"tree.{key}" if ctx == CTX_TREE else "token_hashes_hex")
            out[key] = snap_container(item, depth + 1, used, lim, child_label, 0, cap)
    return out


def snapshot_json(val: Any, *, max_nodes: int = MAX_JSON_NODES, max_list_len: int = MAX_JSON_LIST_LEN,
                  max_dict_keys: int = MAX_JSON_DICT_KEYS, max_text_bytes: int = MAX_JSON_TEXT_BYTES,
                  what: str = "JSON value") -> Any:
    """A deep copy of a JSON value taken once, before anything is validated, hashed or evaluated.
    A dict or list (or a subclass) becomes a fresh built-in dict or list, read once through the
    built-in `dict.items` view / `list.copy` over its own storage, so that no overridden
    `__getitem__`, `__iter__`, `keys`, `items` or `__len__` of a subclass runs; keys must be exact
    `str`. Leaves must be None or exactly bool, int, float or str. Everything else (tuple, set,
    frozenset, bytes, datetime, a str or int subclass, any other object) is refused: VC-R02.
    The copy is bounded while it is read (`snap_container`): every value counts one node against
    `max_nodes` and every key and string leaf charges its expanded UTF-8 byte length against
    `max_text_bytes` (shared-reference DAGs and shared strings are counted per expanded occurrence),
    refusing oversized inputs before copying or serializing: VC-R02 / VERICULL_V5_E_LENGTH."""
    if any(type(cap) is not int or cap < 1 for cap in (max_nodes, max_list_len, max_dict_keys, max_text_bytes)):
        raise ValueError("VC-R02 violation: a snapshot limit must be a positive integer")
    if _is_leaf(val):
        if type(val) is str:
            utf8_byte_len_bounded(val, f"{what} text byte length", max_text_bytes, 0)
        return val
    return snap_container(val, 0, [1, 0], (max_nodes, max_list_len, max_dict_keys, max_text_bytes), what)


def v5_admit_record(record: Any) -> dict[str, Any]:
    """The snapshot (`snapshot_json`, at most 65536 JSON values, 4096 elements per list and 64 MiB
    expanded text bytes) of a record whose text fields have the types the feature extractor assumes:
    `case_id`, `file_path`, `vuln_class`, `source_snippet` and the telemetry texts are absent, null
    or exactly `str` (a number, boolean, list or object is refused, never stringified); `telemetry`,
    when the key is present, is an object (null is refused); `telemetry.severity`, when the key is
    present, is a string (null is refused: only an omitted severity means "medium")."""
    record = snapshot_json(record, max_nodes=65536, max_list_len=4096, max_text_bytes=MAX_JSON_TEXT_BYTES, what="record")
    if type(record) is not dict:
        raise ValueError("VC-R02 violation: record must be an object")
    for key in _RECORD_TEXT_FIELDS:
        if record.get(key) is not None and type(record[key]) is not str:
            raise ValueError(f"VC-R02 violation: {key} must be a string")
    if "telemetry" in record:
        tel = record["telemetry"]
        if type(tel) is not dict:
            raise ValueError("VC-R02 violation: telemetry must be an object")
        if "severity" in tel and type(tel["severity"]) is not str:
            raise ValueError("VC-R02 violation: telemetry.severity must be a string")
        for key in _FEATURE_TEXT_FIELDS:
            if tel.get(key) is not None and type(tel[key]) is not str:
                raise ValueError(f"VC-R02 violation: telemetry.{key} must be a string")
    return record


def encode_utf8_bounded(text: str, what: str, cap: int = V.VERICULL_V5_MAX_HAYSTACK_LEN, used: int = 0) -> bytes:
    """`core.utf8_bytes(text)` (a lone surrogate becomes U+FFFD, as TextEncoder does), refused
    with VERICULL_V5_E_LENGTH when `used` plus its byte length exceeds `cap`. A text that could
    exceed the cap is first measured in 65536-code-point slices that are dropped at once, so a
    refusal has allocated one slice, never the whole encoding. The reported length of a refused
    text is a lower bound: measuring stops at the first slice that crosses the cap."""
    if not isinstance(text, str) or isinstance(used, bool) or not isinstance(used, int) or used < 0:
        raise ValueError(f"VC-R02 violation: {what} needs a string")
    n = len(text)
    if used + n > cap:  # code points <= UTF-8 bytes
        raise _too_long(f"{what} (at least)", used + n, cap)
    if used + 4 * n > cap and not text.isascii():
        total = used
        for i in range(0, n, _CHUNK):
            total += len(K.utf8_bytes(text[i : i + _CHUNK]))
            if total > cap:
                raise _too_long(f"{what} (at least)", total, cap)
    return K.utf8_bytes(text)


def js_trim(text: str) -> str:
    """`text` without leading and trailing ECMAScript white space, in linear time."""
    i, j = 0, len(text)
    while i < j and text[i] in _JS_WS:
        i += 1
    while j > i and text[j - 1] in _JS_WS:
        j -= 1
    return text[i:j]


def v5_trim_text(text: str) -> str:
    """The ABI 500 trim: `js_trim`, then every leading and trailing U+001C..U+001F and U+0085
    (white space to Python only) becomes "_". The result is empty under Python `str.strip()`
    exactly when it is empty under ECMAScript `trim()`, and exactly when it is ""."""
    t = js_trim(text)
    i, j = 0, len(t)
    while i < j and t[i] in _PY_ONLY_WS:
        i += 1
    while j > i and t[j - 1] in _PY_ONLY_WS:
        j -= 1
    return "_" * i + t[i:j] + "_" * (len(t) - j)


def v5_explicit_lang(val: Any, what: str, python_ok: bool) -> int | None:
    """An explicit grammar: None when absent (None or a blank string), otherwise its code. A
    name is trimmed (`js_trim`) and lower-cased over ASCII only; a number must be an integer in
    0..6 (or 8 when `python_ok`). A boolean, 7 (TEXT), a fraction, an unknown name, a list or an
    object is refused (VC-R02), never replaced by an inferred grammar."""
    if val is None:
        return None
    if isinstance(val, str):
        name = js_trim(val).translate(_ASCII_LOWER)
        if name == "":
            return None
        if python_ok and name in PY_LANG_NAMES:
            return V.VERICULL_V5_LANG_PYTHON_HASH
        if name in SOURCE_LANG_NAMES:
            return K.infer_lang_code("", name)
    else:
        code = _integral(val)
        if code is not None and (0 <= code <= K.VERICULL_LANG_VERILOG or (python_ok and code == V.VERICULL_V5_LANG_PYTHON_HASH)):
            return code
    raise ValueError(f"VC-R02 violation: invalid {what}")


def v5_norm_feature_text(text: str) -> str:
    """The canonical form of a text the feature extractor reads, one code point for one, at every
    position (interior and boundary): U+001C..U+001F and U+0085 (white space to Python only)
    become U+007F, which is neither white space nor an identifier character in either runtime;
    U+FEFF (white space to ECMAScript only) becomes a space; U+0130, U+0131, U+017F and U+212A
    (which case-fold onto ASCII i, s, k) become U+FFFD. Afterwards `\\s`, `strip`/`trim` and
    case-insensitive ASCII matching agree between Python and ECMAScript on the text."""
    if type(text) is not str:
        raise ValueError("VC-R02 violation: a feature text must be a string")
    return text.translate(_FEATURE_NORM)


def v5_features_36(record: dict[str, Any], claims: list[Any], sw: dict[str, Any]) -> tuple[float, ...]:
    """The 36 binary32 features of ABI 500 as an immutable tuple: `v5_extract_features_36`
    (vericull/core_v5_features.py, the linear-time ABI 500 extractor; the pinned ABI 402
    `core.extract_features_36` is not called) over the admitted record, its snapshotted claims
    and the sweep result. Identical to `v5Features36` in verifier-core-v5.js."""
    from .core_v5_features import v5_extract_features_36  # imported here: that module imports this one

    feats = v5_extract_features_36(record, claims, sw)
    if type(feats) is not tuple or len(feats) != 36:
        raise ValueError(f"VC-R02 / VERICULL_V5_E_INVALID: feature vector has {len(feats)} entries, not 36")
    return feats


def classify_v5_bytes(buf: bytes, lang: int) -> tuple[list[int], dict[str, int], bytes, list[int], bool]:
    """The ABI 500 byte classifier `(inactive_prefix, stats, active_bytes, literal_prefix,
    lexer_ambiguous)` for a trusted grammar 0..8: the O(N) port of
    native/vericull_v5_lex.inc in vericull/core_v5_lex.py (not the ABI 402 lexer of core.py)."""
    if isinstance(lang, bool) or not isinstance(lang, int) or not 0 <= lang <= V.VERICULL_V5_LANG_PYTHON_HASH:
        raise ValueError("VC-R02 violation: classify_v5_bytes needs a grammar code 0..8")
    return core_v5_lex.classify_v5_bytes(buf, lang)


def sweep_needles_v5(source_text: str, claims: list[Any], lang_mode: int) -> dict[str, Any]:
    """`vc5_sweep_impl` (native/vericull_v5_ac.inc): the lexically masked Aho-Corasick claim sweep
    over `classify_v5_bytes`. Only when the trusted `lang_mode` is AUTO may the first claim's
    `lang_hint` choose a source grammar (0..6, never TEXT or PYTHON_HASH). The result has the
    shape of `core.sweep_needles_aho_corasick`, which `v5_extract_features_36` reads."""
    if not isinstance(source_text, str) or not isinstance(claims, list):
        raise ValueError("VC-R01 violation: source text must be a string and claims a list")
    n = len(claims)
    if n > K.VERICULL_MAX_CLAIMS:
        raise ValueError(f"VC-R01 violation: claims length {n} exceeds {K.VERICULL_MAX_CLAIMS}")
    buf = encode_utf8_bounded(source_text, "source byte length")  # refused before the encoding is allocated
    hlen = len(buf)
    lang = lang_mode
    if n > 0 and isinstance(claims[0], dict) and "lang_hint" in claims[0]:
        # A malformed hint is refused under every trusted grammar; a valid one counts under AUTO only.
        hint = v5_explicit_lang(claims[0]["lang_hint"], "claim[0].lang_hint", False)
        if lang == K.VERICULL_LANG_AUTO and hint is not None:
            lang = hint
    if isinstance(lang, bool) or not isinstance(lang, int) or not 0 <= lang <= V.VERICULL_V5_LANG_PYTHON_HASH:
        raise ValueError("VC-R02 violation: classify_v5_bytes needs a grammar code 0..8")
    inactive, stats, active, literal, amb, doubt = core_v5_lex.classify_v5_bytes_doubt(buf, lang)

    def fnv(h: int, v: int) -> int:
        return ((h ^ v) * K.FNV_PRIME_64) & K.MASK_64

    nxt, fail, link, outs = [[-1] * 256], [0], [0], [[]]  # goto, failure, dictionary link, claims ending here
    meta: list[tuple[int, int, int, int, bool]] = []  # (needle_len, must_be_absent, span_start, span_end, span_invalid)
    for c, cl in enumerate(claims):
        if not isinstance(cl, dict):
            raise ValueError(f"VC-R01 violation: claim[{c}] must be an object")
        needle = cl.get("needle")  # read once; more than 63 code points is more than 63 bytes, so it is not encoded
        nb = K.utf8_bytes(needle) if isinstance(needle, str) and len(needle) <= 63 else b""
        if not 1 <= len(nb) <= 63:
            raise ValueError(f"VC-R01 violation: claim[{c}] needle must be 1..63 UTF-8 bytes")
        absent = K.require_flag(cl.get("must_be_absent"), f"claim[{c}].must_be_absent")
        start = K.require_nonneg_int(cl.get("span_start", 0), f"claim[{c}].span_start", 0xFFFFFFFF)
        raw_end = K.require_nonneg_int(cl.get("span_end", 0), f"claim[{c}].span_end", 0xFFFFFFFF)
        end = hlen if (raw_end == 0 or raw_end > hlen) else raw_end
        meta.append((len(nb), absent, start, end, start > end))
        if start > end:
            continue  # an invalid span never enters the automaton
        cur = 0
        for b in nb:
            if nxt[cur][b] == -1:
                nxt[cur][b] = len(nxt)
                nxt.append([-1] * 256)
                fail.append(0)
                link.append(0)
                outs.append([])
            cur = nxt[cur][b]
        outs[cur].append(c)
    queue: list[int] = []
    for b in range(256):
        if nxt[0][b] != -1:
            queue.append(nxt[0][b])
        else:
            nxt[0][b] = 0
    for u in queue:  # breadth-first: the list grows while it is walked
        for b in range(256):
            v = nxt[u][b]
            if v != -1:
                fail[v] = nxt[fail[u]][b]
                link[v] = fail[v] if outs[fail[v]] else link[fail[v]]
                queue.append(v)
            else:
                nxt[u][b] = nxt[fail[u]][b]

    first, shadow, doubt_hit, state = [-1] * n, [-1] * n, [False] * n, 0
    for pos in range(hlen):
        state = nxt[state][buf[pos]]
        hit = state
        while hit != 0:
            for c in outs[hit]:
                nlen, absent, start, end, _ = meta[c]
                m0, m1 = pos + 1 - nlen, pos + 1
                if m0 < start or m1 > end:
                    continue
                # A positive claim does not anchor on a match that lies entirely inside literal
                # bytes. An absence claim still fails on it.
                live = inactive[m1] == inactive[m0] and not (absent == 0 and literal[m1] - literal[m0] == nlen)
                # A match that touches bytes in doubt decides nothing: it is no active match, and the claim is held.
                in_doubt = doubt[m1] != doubt[m0]
                doubt_hit[c] = doubt_hit[c] or in_doubt
                if live and not in_doubt:
                    if first[c] == -1:
                        first[c] = m0
                elif not live and shadow[c] == -1:
                    shadow[c] = m0
            hit = link[hit]

    # A claim with no active match outside doubt and a match that touches doubt cannot be decided in either
    # polarity: the buffer is reported as lexically ambiguous and every claim is held.
    amb = amb or any(not meta[c][4] and first[c] < 0 and doubt_hit[c] for c in range(n))
    digest, passed, failed, results = K.FNV_OFFSET_64, 0, -1, []
    for c, cl in enumerate(claims):
        nlen, absent, start, end, invalid = meta[c]
        first_off = first[c] if not invalid else -1
        shad_off = shadow[c] if not invalid else -1
        # An invalid span or a lexically ambiguous buffer satisfies no claim of either polarity.
        satisfied = (not invalid) and (not amb) and ((first_off >= 0) != (absent == 1))
        for word in (c, first_off & 0xFFFFFFFF, shad_off & 0xFFFFFFFF, 0xA5 if satisfied else 0x5A):
            digest = fnv(digest, word)
        passed += int(satisfied)
        if not satisfied and failed == -1:
            failed = c
        results.append({
            "index": c, "needle": cl["needle"], "must_be_absent": absent, "span_start": start, "span_end": end,
            "matched_offset": first_off, "comment_shadow_offset": shad_off, "satisfied": satisfied,
            "span_invalid": invalid, "needle_len": nlen, **({"lexer_ambiguous": True} if amb else {}),
        })
    if n == 0:  # zero claims: an unanchored finding fails closed at index 0
        digest, failed = fnv(fnv(K.FNV_OFFSET_64, 0), 0x5A), 0
    return {
        "passed_count": passed, "failed_index": failed, "matched_offsets": [r["matched_offset"] for r in results],
        "comment_shadow_offsets": [r["comment_shadow_offset"] for r in results], "sweep_digest_int": digest,
        "sweep_digest_hex": f"0x{digest:016x}", "lex_stats": stats,
        "active_code_text": active.decode("utf-8", errors="replace"), "claim_results": results,
        "claim_satisfied": [r["satisfied"] for r in results], "claim_span_invalid": [r["span_invalid"] for r in results],
        "lexer_ambiguous": amb,
    }
