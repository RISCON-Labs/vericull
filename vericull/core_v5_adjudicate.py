# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""ABI 500 adjudication: the pure-Python port of `vericull_v5_adjudicate_500` and the ctypes
call into libvericull_core_v5 over the same prepared inputs. Both return the same report dict
(integers and hex strings only), so `adjudicate_v5(...) == adjudicate_v5_native(...)` is the
bit-for-bit parity statement. The claim sweep (`sweep_needles_v5`, native/vericull_v5_ac.inc)
and its byte classifier (`classify_v5_bytes`) live in vericull/core_v5_sweep.py and are
re-exported here; vericull/core.py is not modified for ABI 500 and its ABI 402 lexer is not
called. The unsigned 32-bit CWE domain and the ABI 500 length limits are enforced here, before
anything is scored or marshalled, identically to public/scripts/verifier-core-v5.js."""

from __future__ import annotations

import math
import re
from types import SimpleNamespace
from typing import Any

from . import core as K
from . import core_v5 as V
from .core_v5_sweep import (  # noqa: F401 (classify_v5_bytes and sweep_needles_v5 are re-exported)
    _ASCII_LOWER, CTX_MODEL, MAX_JSON_DICT_KEYS, MAX_JSON_LIST_LEN, MAX_JSON_NODES, MAX_JSON_TEXT_BYTES,
    _charge_text, _integral, _is_leaf, _too_long,
    classify_v5_bytes, encode_utf8_bounded, fp_is_tonearest_500, snap_container, snapshot_json, sweep_needles_v5,
    utf8_byte_len_bounded, v5_admit_record, v5_explicit_lang, v5_features_36, v5_norm_feature_text, v5_trim_text,
)

_HEX64 = re.compile(r"[0-9a-f]{64}")
_U64_HEX = re.compile(r"0x[0-9a-fA-F]{1,16}")
_CWE_RE = re.compile(r"cwe-([0-9]+)", re.I | re.A)
_MAX_ITEM_TOKENS = 32  # uint64_t tokens[32] of vericull_v5_pattern_item_t
_TREE_KEYS = ("si", "sc", "lc", "rc", "bw")


def _catalog_tokens(item: dict[str, Any], idx: int) -> list[int]:
    """The token hashes of one catalog item as distinct unsigned 64-bit integers. Absent or null
    is none; otherwise a list of at most 32 elements. Nothing is reduced modulo 2^64, sliced or
    skipped. The element domain is the same here and in `catalogTokens` (verifier-core-v5.js):

    JSON wire rule: an element is a `"0x"` string of 1..16 ASCII hex digits (0..2^64-1) or a JSON
    integral number in 0..2^53-1 (0..9007199254740991; integral `1.0` included, because
    `JSON.parse` reads it as the number 1 and `json.loads` as the float 1.0). A value in
    2^53..2^64-1 must be a `"0x..."` string, so no IEEE-754 JSON parser can lose precision.

    Direct API rule: the same domain. In Python a `"0x"` string, or an `int` or finite integral
    `float` in 0..2^53-1 (never a bool, a fractional float, a negative or an int >= 2^53); in
    JavaScript a `"0x"` string or a safe-integer `number` in 0..2^53-1 (never a BigInt, a
    boolean, a fraction, a negative or a number >= 2^53)."""
    raw = item.get("token_hashes_hex")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"VC-R02 violation: pattern_catalog[{idx}].token_hashes_hex must be a list")
    if len(raw) > _MAX_ITEM_TOKENS:
        raise _too_long(f"pattern_catalog[{idx}].token_hashes_hex length", len(raw), _MAX_ITEM_TOKENS)
    out: dict[int, None] = {}
    for k, h in enumerate(raw):
        val = int(h, 16) if isinstance(h, str) and _U64_HEX.fullmatch(h) else (None if isinstance(h, str) else _integral(h))
        if val is None or not 0 <= val <= (0xFFFFFFFFFFFFFFFF if isinstance(h, str) else 0x1FFFFFFFFFFFFF):
            raise ValueError(f"VC-R02 violation: pattern_catalog[{idx}].token_hashes_hex[{k}] must be an unsigned 64-bit integer "
                             "(a 0x string of 1..16 hex digits, or an integer up to 2^53-1)")
        out[val] = None
    return list(out)


def v5_query_cwe_id(vuln_class: str) -> int:
    """The query CWE id of ABI 500: the first `cwe-<ASCII digits>` (any case) as an unsigned
    32-bit integer. A value above 0xFFFFFFFF is 0 (no CWE), never its residue modulo 2^32.
    Identical to `v5QueryCweId` in public/scripts/verifier-core-v5.js; the C core receives it."""
    m = _CWE_RE.search(vuln_class)
    digits = m.group(1).lstrip("0") if m else ""
    return int(digits) if 0 < len(digits) <= 10 and int(digits) <= V.VERICULL_V5_MAX_CWE_ID else 0


def _catalog_cwe_id(item: Any, idx: int) -> int:
    """A catalog `cwe_id`: absent is 0; present must be an integer in 0..0xFFFFFFFF."""
    if not isinstance(item, dict) or "cwe_id" not in item:
        return 0
    cwe = _integral(item["cwe_id"])
    if cwe is None or not 0 <= cwe <= V.VERICULL_V5_MAX_CWE_ID:
        raise ValueError(f"VC-R02 violation: pattern_catalog[{idx}].cwe_id must be an integer in 0..4294967295")
    return cwe


def v5_lang_mode(record: dict[str, Any]) -> int:
    """Trusted grammar for a record. An explicit `language` is validated (`v5_explicit_lang`:
    0..6, 8 or a known name; anything else is VC-R02) and wins. Only when it is absent, null or
    blank is the grammar inferred from `file_path`, trimmed by the ABI 500 rule and lower-cased
    over ASCII: 8 for .py/.pyi, otherwise the ABI 402 inference (0..6)."""
    lang = v5_explicit_lang(record.get("language"), "language", True)
    if lang is not None:
        return lang
    path = v5_trim_text(K.opt_text(record.get("file_path"), "file_path")).translate(_ASCII_LOWER)
    if path.endswith((".py", ".pyi")):
        return V.VERICULL_V5_LANG_PYTHON_HASH
    return K.infer_lang_code(path, None)


def _needle_lengths(raw_claims: Any) -> list[int]:
    """The UTF-8 byte length (1..63) of every claim needle of a snapshotted record, measured
    (`utf8_byte_len_bounded`) before any needle or text is encoded: at most 32 claims, each an
    object whose needle is a string of at most 63 code points."""
    if type(raw_claims) is not list:
        raise ValueError("VC-R01 violation: claims must be a list")
    if len(raw_claims) > K.VERICULL_MAX_CLAIMS:
        raise ValueError(f"VC-R01 violation: claims length {len(raw_claims)} exceeds {K.VERICULL_MAX_CLAIMS}")
    lens = []
    for i, cl in enumerate(raw_claims):
        if type(cl) is not dict:
            raise ValueError(f"VC-R01 violation: claim[{i}] must be an object")
        needle = cl.get("needle")  # 63 code points are at most 252 bytes, so the measurement itself never refuses
        nlen = utf8_byte_len_bounded(needle, f"claim[{i}] needle", 252) if type(needle) is str and len(needle) <= 63 else 0
        if not 1 <= nlen <= 63:
            raise ValueError(f"VC-R01 violation: claim[{i}] needle must be 1..63 UTF-8 bytes")
        lens.append(nlen)
    return lens


def _snapshot_claims(raw_claims: list[Any], lens: list[int]) -> tuple[list[dict[str, Any]], tuple[tuple[bytes, int, int, int, int], ...]]:
    """Fresh claim dicts (what the sweep and the feature extractor read) and the immutable
    5-tuples `(needle_bytes, span_start, span_end, must_be_absent, lang_hint)` the native call
    marshals. `lens` are the measured needle lengths of `_needle_lengths`; a needle is encoded
    only here, after the recall query length was admitted, and must have its measured length."""
    claims, marshalled = [], []
    for i, (cl, nlen) in enumerate(zip(raw_claims, lens, strict=True)):
        needle = cl["needle"]
        nb = bytes(K.utf8_bytes(needle))  # the marshalled needle is an exact built-in bytes object
        if len(nb) != nlen:
            raise ValueError(f"VC-R01 violation: claim[{i}] needle must be 1..63 UTF-8 bytes")
        snap = {
            "needle": needle,
            "span_start": K.require_nonneg_int(cl.get("span_start", 0), f"claim[{i}].span_start", 0xFFFFFFFF),
            "span_end": K.require_nonneg_int(cl.get("span_end", 0), f"claim[{i}].span_end", 0xFFFFFFFF),
            "must_be_absent": K.require_flag(cl.get("must_be_absent"), f"claim[{i}].must_be_absent"),
        }
        hint = None
        if i == 0 and "lang_hint" in cl:
            hint = snap["lang_hint"] = v5_explicit_lang(cl["lang_hint"], "claim[0].lang_hint", False)
        claims.append(snap)
        marshalled.append((nb, snap["span_start"], snap["span_end"], snap["must_be_absent"], hint or 0))
    return claims, tuple(marshalled)


def _number(x: Any, what: str) -> float:
    """A model number as a float. Only an exact int or float is one: a bool, a string or null is
    refused, never coerced. An int beyond the binary64 range is +-inf, as `JSON.parse` reads it."""
    if type(x) not in (int, float):
        raise ValueError(f"VC-R02 violation: {what} must be a number")
    try:
        return float(x)
    except OverflowError:
        return math.inf if x > 0 else -math.inf


_MAX_MODEL_TEXT_BYTES = 4 * 1024 * 1024  # 4 MiB expanded key+string cap for a 256-tree GBDT model


def snapshot_model(model: Any) -> Any:
    """`snapshot_json` of a router model under the model's own bounds, each checked before
    anything it bounds is copied: at most 32 top-level keys, at most 256 `trees`, at most 32
    elements in each of a tree's five arrays, at most 50000 JSON values and 4 MiB expanded text
    bytes in all (VC-R02 / VERICULL_V5_E_LENGTH). A value that is not an object is snapshotted as
    it is; `_model_parts` refuses it."""
    if _is_leaf(model):
        if type(model) is str:
            utf8_byte_len_bounded(model, "model text byte length", _MAX_MODEL_TEXT_BYTES, 0)
        return model
    is_obj = isinstance(model, dict)
    if is_obj and dict.__len__(model) > 32:
        raise _too_long("model key count", dict.__len__(model), 32)
    return snap_container(model, 0, [1, 0], (50000, MAX_JSON_LIST_LEN, MAX_JSON_DICT_KEYS, _MAX_MODEL_TEXT_BYTES), "model", CTX_MODEL if is_obj else 0)


def snapshot_catalog(catalog: Any) -> Any:
    """`snapshot_json` of a pattern catalog under the catalog's own bounds, each checked before
    anything it bounds is copied: at most 65536 items, at most 16 keys per item, at most 32
    `token_hashes_hex` elements, at most 2300000 JSON values and 64 MiB expanded text bytes in all
    (VC-R02 / VERICULL_V5_E_LENGTH). A value that is not a list is snapshotted as it is;
    `_catalog_parts` refuses it."""
    if _is_leaf(catalog):
        if type(catalog) is str:
            utf8_byte_len_bounded(catalog, "pattern_catalog text byte length", MAX_JSON_TEXT_BYTES, 0)
        return catalog
    if not isinstance(catalog, list):
        return snap_container(catalog, 0, [1, 0], (MAX_JSON_NODES, MAX_JSON_LIST_LEN, MAX_JSON_DICT_KEYS, MAX_JSON_TEXT_BYTES), "pattern_catalog")
    n = list.__len__(catalog)
    if n > V.VERICULL_V5_MAX_CATALOG_ITEMS:
        raise _too_long("pattern_catalog length", n, V.VERICULL_V5_MAX_CATALOG_ITEMS)
    used, lim = [1 + n, 0], (MAX_JSON_NODES, MAX_JSON_LIST_LEN, 16, MAX_JSON_TEXT_BYTES)
    out = []
    for i, item in enumerate(list.copy(catalog)):
        if _is_leaf(item):
            if type(item) is str:
                _charge_text(item, used, MAX_JSON_TEXT_BYTES, "pattern_catalog")
            out.append(item)
        else:
            out.append(snap_container(item, 1, used, lim, "pattern_catalog"))
    return out


def _norm_tree(tree: Any) -> Any:
    """`tree` with every finite integral float of `si`, `lc`, `rc` and `num_nodes` as the int it
    denotes (JSON `0.0` is the number 0 to `JSON.parse`); every other value is left as it is for
    the validators to refuse."""
    if type(tree) is not dict:
        return tree
    out = dict(tree)
    for k in ("si", "lc", "rc"):
        if type(tree.get(k)) is list:
            out[k] = [x if _integral(x) is None else _integral(x) for x in tree[k]]
    if _integral(tree.get("num_nodes")) is not None:
        out["num_nodes"] = _integral(tree["num_nodes"])
    return out


def _model_parts(model: Any) -> tuple[float, tuple[tuple[Any, ...], ...]]:
    """`(base_score_logit as binary32, frozen trees)` of a snapshotted router model: at most 256
    trees that pass `core.validate_gbdt_trees` for 36 features after `_norm_tree`, each frozen as
    the immutable `(num_nodes, si, sc, lc, rc, bw)` of int and float tuples that both the
    pure-Python scorer and the native marshaller read. Every stored `si`, `lc` and `rc` value,
    leaf nodes included, is an integer in the int32_t range of `vericull_v5_tree_t`; `num_nodes`,
    when present, equals the node count. The model object is not read again after this."""
    if type(model) is not dict or type(model.get("trees")) is not list:
        raise ValueError("VC-R02 violation: model must be an object and model.trees a list")
    if len(model["trees"]) > V.VERICULL_V5_MAX_TREES:
        raise _too_long("model.trees length", len(model["trees"]), V.VERICULL_V5_MAX_TREES)
    base = K.f32(K.require_finite_number(model.get("base_score_logit"), "base_score_logit"))  # never a bool, string or null
    trees = [_norm_tree(tree) for tree in model["trees"]]
    K.validate_gbdt_trees(trees, 36)
    frozen = []
    for t, tree in enumerate(trees):
        if type(tree) is not dict or any(type(tree.get(k)) is not list for k in _TREE_KEYS):
            raise ValueError(f"VC-R02 violation: model.trees[{t}] must be an object with si, sc, lc, rc and bw lists")
        nn = len(tree["lc"])
        if not 1 <= nn <= K.VERICULL_MAX_NODES or any(len(tree[k]) != nn for k in _TREE_KEYS):
            raise ValueError(f"VC-R02 violation: model.trees[{t}] must have 1..{K.VERICULL_MAX_NODES} nodes in five lists of one length")
        si, lc, rc = (tuple(tree[k]) for k in ("si", "lc", "rc"))
        if any(type(v) is not int or not -0x80000000 <= v <= 0x7FFFFFFF for v in (*si, *lc, *rc)):
            raise ValueError(f"VC-R02 violation: model.trees[{t}].si/lc/rc must hold 32-bit signed integers")
        if "num_nodes" in tree and (type(tree["num_nodes"]) is not int or tree["num_nodes"] != nn):
            raise ValueError(f"VC-R02 violation: model.trees[{t}].num_nodes must be its node count {nn}")
        sc, bw = (tuple(_number(x, f"model.trees[{t}].{k}[]") for x in tree[k]) for k in ("sc", "bw"))
        frozen.append((nn, si, sc, lc, rc, bw))
    return base, tuple(frozen)


def _catalog_parts(catalog: Any) -> tuple[tuple[int, int, int, tuple[int, ...]], ...]:
    """The frozen pattern catalog `((scope, cwe_id, token_count, token_hashes), ...)` of a
    snapshotted catalog: at most 65536 objects that pass `core.validate_pattern_catalog`, with a
    `cwe_id` in the unsigned 32-bit domain and `token_hashes_hex` in the domain of `_catalog_tokens`."""
    if type(catalog) is not list:
        raise ValueError("VC-R02 violation: pattern_catalog must be a list")
    if len(catalog) > V.VERICULL_V5_MAX_CATALOG_ITEMS:
        raise _too_long("pattern_catalog length", len(catalog), V.VERICULL_V5_MAX_CATALOG_ITEMS)
    cwes = [_catalog_cwe_id(it, i) for i, it in enumerate(catalog)]
    cat = K.validate_pattern_catalog(catalog)
    out = []
    for i, it in enumerate(catalog):
        if type(it) is not dict:
            raise ValueError(f"VC-R02 violation: pattern_catalog[{i}] must be an object")
        scope, token_count = (_integral(v) for v in cat[i])
        if scope is None or token_count is None or not 0 <= scope <= 3 or token_count < 0:
            raise ValueError(f"VC-R02 violation: pattern_catalog[{i}] scope must be 0..3 and token_count a non-negative integer")
        out.append((scope, cwes[i], token_count, tuple(_catalog_tokens(it, i))))
    return tuple(out)


def validate_v5_trust_artifacts(router_model: Any, pattern_catalog: Any) -> None:
    """Refuse (VC-R02) a router model or pattern catalog that ABI 500 adjudication would refuse:
    the model must be a JSON object with a finite numeric `base_score_logit` inside binary32 and
    at most 256 trees valid for 36 features; the catalog a list of at most 65536 valid items with
    `cwe_id` in 0..4294967295 and `token_hashes_hex` as documented at `_catalog_tokens`. Called
    before a suite receipt hashes or signs them. Identical to `validateV5TrustArtifacts`."""
    _model_parts(snapshot_model(router_model))
    _catalog_parts(snapshot_catalog(pattern_catalog))


def _prepare(record, model, catalog, model_sha256, catalog_sha256, witness, has_w, require, lang_mode):
    """Admission of one adjudication. The record, model and catalog are snapshotted once, under
    their size bounds (`v5_admit_record`, `snapshot_model`, `snapshot_catalog`), and never read
    from the caller again; everything the scorers and the native marshaller use is returned as
    immutable tuples and exact `bytes`. `has_w` is returned as an exact int 0 or 1."""
    if not fp_is_tonearest_500():
        raise ValueError("VC-R02 / VERICULL_V5_E_INVALID: IEEE-754 round-to-nearest-even required")
    record = v5_admit_record(record)
    model, catalog = snapshot_model(model), snapshot_catalog(catalog)
    if type(model) is not dict or type(model.get("trees")) is not list or type(catalog) is not list:
        raise ValueError("VC-R02 violation: model.trees and catalog must be lists")
    for name, hx in (("model_sha256", model_sha256), ("catalog_sha256", catalog_sha256), ("witness_digest_sha256", witness)):
        if type(hx) is not str or not _HEX64.fullmatch(hx):
            raise ValueError(f"VC-R02 violation: {name} must be 64 lowercase hex characters")
    hw = _integral(has_w)  # 0, 1 or the integral float 0.0 / 1.0 of a JSON wire value; never a bool
    if hw not in (0, 1) or type(require) is not bool:
        raise ValueError("VC-R02 violation: has_signed_exec_witness must be 0 or 1 and require_signed_witness a boolean")
    has_w = int(hw)
    if (witness == "0" * 64) != (has_w == 0):
        raise ValueError("VC-R02 / VERICULL_V5_E_INVALID: witness digest must be all zero exactly when no signed witness was verified")
    # ABI 500 limits, checked before anything is encoded, allocated, scored or marshalled.
    if len(model["trees"]) > V.VERICULL_V5_MAX_TREES:
        raise _too_long("model.trees length", len(model["trees"]), V.VERICULL_V5_MAX_TREES)
    if len(catalog) > V.VERICULL_V5_MAX_CATALOG_ITEMS:
        raise _too_long("pattern_catalog length", len(catalog), V.VERICULL_V5_MAX_CATALOG_ITEMS)
    cap, what = V.VERICULL_V5_MAX_HAYSTACK_LEN, "recall query byte length"
    fp, vc, src = ("" if record.get(k) is None else record[k] for k in ("file_path", "vuln_class", "source_snippet"))
    # The recall query is "fp vc src needle needle ...". Its exact byte length is known, and
    # checked against the 64 MiB cap, before any of the three texts or any needle is encoded.
    fp_len, vc_len, src_len = (utf8_byte_len_bounded(text, what, cap) for text in (fp, vc, src))
    raw_claims = K.record_claims(record)
    needle_lens = _needle_lengths(raw_claims)
    total_q_len = fp_len + 1 + vc_len + 1 + src_len + 1 + sum(needle_lens) + max(len(needle_lens) - 1, 0)
    if total_q_len > cap:
        raise _too_long(what, total_q_len, cap)
    claims, marshalled = _snapshot_claims(raw_claims, needle_lens)
    rec_lang = v5_lang_mode(record)  # record.language is validated even when lang_mode overrides it
    lang = rec_lang if lang_mode is None else _integral(lang_mode)
    if lang is None:
        raise ValueError("VC-R02 violation: lang_mode must be an integer")
    lang = lang if 0 <= lang <= 8 else 0
    src_bytes = K.utf8_bytes(src)
    query = b" ".join((K.utf8_bytes(fp), K.utf8_bytes(vc), src_bytes, b" ".join(m[0] for m in marshalled)))
    if type(src_bytes) is not bytes or type(query) is not bytes or len(src_bytes) != src_len or len(query) != total_q_len:
        raise ValueError("VC-R02 / VERICULL_V5_E_LENGTH: the encoded recall query does not have its measured length")
    sw = sweep_needles_v5(src, claims, lang)
    feats = v5_features_36(record, claims, sw)
    base, marshalled_trees = _model_parts(model)
    marshalled_patterns = _catalog_parts(catalog)
    passes, attempts = K.require_trial_counts(record)
    s3, s4 = (None if record.get(k) is None else K.require_nonneg_int(record[k], k, 100000) for k in ("s3_passes", "s4_passes"))
    if (s3 is not None and s3 > passes) or (s4 is not None and s4 > passes) or (s3 is not None and s4 is not None and s4 > s3):
        raise ValueError("VC-R02 violation: stage passes must satisfy s4 <= s3 <= repro_passes")
    return SimpleNamespace(
        src=src_bytes, claims=claims, marshalled_claims=marshalled, marshalled_trees=marshalled_trees,
        marshalled_patterns=marshalled_patterns, sw=sw, feats=feats, base=base, lang=lang,
        query=query, cwe=v5_query_cwe_id(vc), passes=passes, attempts=attempts, s3=s3, s4=s4,
        has_inv=K.require_static_invariant_flag(record), mask=K.require_stage_mask(record),
        flags=V.VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS if require else 0, has_w=has_w,
        digests=tuple(bytes.fromhex(h) for h in (model_sha256, catalog_sha256, witness)),
    )


def _recall(p) -> tuple[float, int, int]:
    """vericull_v5_pattern_recall_ex: binary32 scoring with the deterministic ln and sqrt, in
    O(|query tokens| + sum of pattern token counts). The distinct query token hashes are indexed
    by their first-seen position; pass 1 counts, per query token, the patterns that hold it
    (document frequency); pass 2 scores each pattern over its matching query tokens in ascending
    query position, which is the order, and so the binary32 sum, of the per-pattern query scan."""
    q = [int(h, 16) for h in K.tokenize_identifier_hashes(p.query.decode("utf-8"))]
    q_pos = {qh: qi for qi, qh in enumerate(q)}
    if len(q_pos) != len(q):
        raise ValueError("VC-R02 / VERICULL_V5_E_INVALID: the recall query token hashes are not distinct")
    pats = p.marshalled_patterns  # ((scope, cwe_id, token_count, distinct token hashes), ...)
    q_df, matched, lookup = [0] * len(q), [], q_pos.get
    for i, item in enumerate(pats):
        hits = [qi for qi in map(lookup, item[3]) if qi is not None]  # at most 32
        if hits:
            hits.sort()
            for qi in hits:
                q_df[qi] += 1
            matched.append((i, hits))
    m1 = V._to_f32(float(len(pats) + 1))
    q_idf = [V._to_f32(1.0 + V._to_f32(V.ln_f64_det_500(V._to_f32(m1 / V._to_f32(float(df + 1)))))) if df > 0 else 0.0
             for df in q_df]
    best, best_idx, best_ov = -1.0, -1, 0
    prior = [V._to_f32(x) for x in (0.0, 0.08, 0.16, 0.24)]
    for i, hits in matched:
        idf_sum = 0.0
        for qi in hits:
            idf_sum = V._to_f32(idf_sum + q_idf[qi])
        scope, cwe_id, tc = pats[i][:3]
        norm = V._to_f32(V.sqrt_f64_det_500(V._to_f32(float(tc + 2))))
        boost = V._to_f32(0.15) if (p.cwe != 0 and cwe_id == p.cwe) else 0.0
        score = V._to_f32(V._to_f32(V._to_f32(idf_sum / norm) + prior[scope]) + boost)
        if score > best:
            best, best_idx, best_ov = score, i, len(hits)
    return (best, best_idx, best_ov) if best_idx >= 0 else (0.0, -1, 0)


def _report(p, verdict, action, stage, eff_q, s3_q, s4_q, amb, n_pass, failed, m_offs, s_offs, pat, prob_bits, ci, digest, seal):
    hx = [d.hex() for d in p.digests]
    return {
        "abi_version": 500, "verdict_state": verdict, "verdict_code": K.VERDICT_CODES[verdict],
        "router_action": action, "highest_stage": stage, "claims_total": len(p.claims),
        "claims_passed": n_pass, "failed_claim_index": failed, "repro_quorum_met": eff_q,
        "s3_quorum_met": s3_q, "s4_quorum_met": s4_q, "lexer_ambiguous": amb,
        "has_signed_exec_witness": p.has_w, "matched_offsets": list(m_offs), "comment_shadow_offsets": list(s_offs),
        "best_pattern_index": pat[1], "best_pattern_overlap": pat[2], "top_pattern_score_bits": V._f32_bits(pat[0]),
        "tp_probability_bits": prob_bits, "wilson_ci95_lower_bits": V._f32_bits(ci[0]),
        "wilson_ci95_upper_bits": V._f32_bits(ci[1]), "sweep_digest_hex": f"0x{digest:016x}",
        "model_sha256": hx[0], "catalog_sha256": hx[1], "witness_digest_sha256": hx[2],
        "flags": p.flags, "lang_mode": p.lang, "provenance_seal_hash": f"0x{seal:016x}",
    }


def adjudicate_v5(record, model, catalog, *, model_sha256, catalog_sha256, witness_digest_sha256="0" * 64,
                  has_signed_exec_witness=0, require_signed_witness=False, lang_mode=None, **extra: Any) -> dict[str, Any]:
    """Pure-Python ABI 500 adjudication, gate for gate and bit for bit `vericull_v5_adjudicate_500`."""
    if extra:
        raise ValueError(f"VC-R02 violation: unexpected option {sorted(extra)}")
    p = _prepare(record, model, catalog, model_sha256, catalog_sha256, witness_digest_sha256,
                 has_signed_exec_witness, require_signed_witness, lang_mode)
    sw, acc = p.sw, p.base
    for _nn, si, sc, lc, rc, bw in p.marshalled_trees:  # the frozen trees of _prepare, never the caller's model
        node = 0
        while lc[node] != -1 or rc[node] != -1:
            node = lc[node] if p.feats[si[node]] < K.f32(sc[node]) else rc[node]
        acc = K.f32(acc + K.f32(bw[node]))  # raises on binary32 overflow (E_PRECISION_LOSS)
    prob, prob_bits = V.sigmoid_det_f32_500(acc)
    action = 2 if prob >= V._to_f32(0.70) else (1 if prob >= V._to_f32(0.30) else 0)
    pat = _recall(p)
    ci = K.compute_wilson_ci95_raw(p.passes, p.attempts)
    wq = V.wilson_quorum_exact_500
    witness_ok = p.flags == 0 or p.has_w == 1
    quorum = witness_ok and wq(p.passes, p.attempts) == 1
    s3_q = witness_ok and p.s3 is not None and wq(p.s3, p.attempts) == 1
    s4_q = witness_ok and p.s4 is not None and wq(p.s4, p.attempts) == 1
    crs, mask, n = sw["claim_results"], p.mask, len(p.claims)
    anchor = any(cr["must_be_absent"] == 0 and cr["needle_len"] > 0 and cr["matched_offset"] >= 0 for cr in crs)
    if not witness_ok:
        stage = 0 if mask & 1 else -1
    elif (mask & 16) and s4_q and anchor:
        stage = 4
    elif (mask & 8) and s3_q and anchor:
        stage = 3
    elif (mask & 4) or ((mask & 24) and p.passes > 0):
        stage = 2
    else:
        stage = 1 if mask & 2 else (0 if mask & 1 else -1)
    eff_q = s4_q if mask & 16 else (s3_q if mask & 8 else quorum)
    amb = bool(sw["lexer_ambiguous"])
    live = [cr for cr in crs if not cr["span_invalid"]]
    polarity = any(cr["must_be_absent"] == 0 for cr in live) and any(
        cr["must_be_absent"] != 0 and cr["span_end"] - cr["span_start"] >= cr["needle_len"] for cr in live)
    verdict = 1
    if n == 0 or (not amb and (sw["failed_index"] != -1 or sw["passed_count"] < n)):
        verdict, stage = 0, -1
    elif amb:
        stage = -1
    elif stage == 4:
        verdict = 4
    elif p.passes > 0 and stage >= 1:
        verdict = 3
    elif p.has_inv != 0 and polarity:
        verdict = 2
    u32, mix = 0xFFFFFFFF, V.splitmix64_500
    pair = lambda lo, hi: (lo & u32) | ((hi & u32) << 32)  # noqa: E731
    bits = ((p.s3 is not None) | ((p.s4 is not None) << 1) | (p.has_inv << 2) | (s3_q << 3) | (s4_q << 4)
            | (amb << 5) | (p.has_w << 6))
    seal = mix(sw["sweep_digest_int"] ^ 0x564356442D353030)
    for word in (pair(500, p.flags), pair(verdict, action), pair(stage, int(eff_q)), pair(p.passes, p.attempts),
                 pair(prob_bits, pat[1]), pair(p.s3 or 0, p.s4 or 0), pair(mask, bits), pair(sw["passed_count"], n)):
        seal = mix(seal ^ word)
    for d in p.digests:
        for w in range(4):
            seal = mix(seal ^ int.from_bytes(d[8 * w : 8 * w + 8], "little"))
    return _report(p, verdict, action, stage, int(eff_q), int(s3_q), int(s4_q), int(amb), sw["passed_count"],
                   sw["failed_index"], sw["matched_offsets"], sw["comment_shadow_offsets"], pat, prob_bits, ci,
                   sw["sweep_digest_int"], seal)


def adjudicate_v5_native(record, model, catalog, *, model_sha256, catalog_sha256, witness_digest_sha256="0" * 64,
                         has_signed_exec_witness=0, require_signed_witness=False, lang_mode=None, lib=None, **extra: Any) -> dict[str, Any]:
    """The same adjudication executed by libvericull_core_v5 (`vericull_v5_adjudicate_500`)."""
    if extra:
        raise ValueError(f"VC-R02 violation: unexpected option {sorted(extra)}")
    from .core_v5_native import call_adjudicate_500

    p = _prepare(record, model, catalog, model_sha256, catalog_sha256, witness_digest_sha256,
                 has_signed_exec_witness, require_signed_witness, lang_mode)
    r = call_adjudicate_500(lib if lib is not None else V.load_native_v5(), p)  # only the frozen `p` is marshalled
    n = len(p.claims)
    return _report(p, r.verdict_state, r.router_action, r.highest_stage, r.repro_quorum_met, r.s3_quorum_met,
                   r.s4_quorum_met, r.lexer_ambiguous, r.claims_passed, r.failed_claim_index, r.matched_offsets[:n],
                   r.comment_shadow_offsets[:n], (r.top_pattern_score, r.best_pattern_index, r.best_pattern_overlap),
                   r.tp_probability_bits, (r.wilson_ci95_lower, r.wilson_ci95_upper), r.sweep_digest,
                   r.provenance_seal_hash)
