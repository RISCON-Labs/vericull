#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
tools/train_vericull_gbdt.py — Pure-Stdlib Second-Order Logistic GBDT Trainer for Vericull v4.0.0

Trains the 64-tree (`max_depth=4`, `<=31` nodes/tree) `VCSF-36` classifier directly from the
synthetic multi-language fixture corpus `corpus/vericull_benchmark_v4.jsonl`:
  1. Executes `vericull.core.sweep_needles_aho_corasick` + `extract_features_36` on all 480 records.
  2. Evaluates strict **fixture-grouped 5-fold cross-validation** (all 10 variants of each
     `fixture_id` stay in the same fold). The resulting scores describe this fixture benchmark.
  3. Fits a 64-tree Newton-Raphson second-order logistic GBDT with deterministic FNV-1a column
     subsampling (`20/36` features per tree) and IEEE-754 `float32` split thresholds & leaf weights.
  4. Writes `native/vericull-gbdt-v4.json` (`vericull.gbdt-router.v4`).

Parameter encoding (N13). `--format legacy-v4` (the default) reproduces the pinned v4 model byte for
byte: its leaf weights and base logit keep the historical 7-decimal rounding, so this mode exists only
to rebuild that legacy artifact, and it refuses to overwrite an existing file with different bytes.
`--format lossless-v4.1` serializes every binary32 parameter (thresholds, leaf weights, base logit) as
the shortest decimal that round-trips to the same float32, trains on exactly those values, checks that
the deserialized model gives bit-identical raw logits for every training row, and writes a new model
version (`vericull-gbdt-v4.1-64t`, default `native/vericull-gbdt-v4.1.json`). It never writes over the
pinned v4 model.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vericull.core import (
    FEATURE_NAMES_36,
    FNV_OFFSET_64,
    FNV_PRIME_64,
    MASK_64,
    VERICULL_MAX_NODES,
    VERICULL_NUM_FEATURES,
    eval_gbdt,
    extract_features_36,
    f32,
    infer_lang_code,
    sweep_needles_aho_corasick,
)

DEFAULT_CORPUS = ROOT / "corpus" / "vericull_benchmark_v4.jsonl"
DEFAULT_OUT = ROOT / "native" / "vericull-gbdt-v4.json"
LEGACY_PINNED_MODELS = (DEFAULT_OUT,)
FORMAT_LEGACY = "legacy-v4"
FORMAT_LOSSLESS = "lossless-v4.1"
LEGACY_VERSION = "vericull-gbdt-v4-64t"
LOSSLESS_VERSION = "vericull-gbdt-v4.1-64t"
LOSSLESS_DEFAULT_OUT = ROOT / "native" / "vericull-gbdt-v4.1.json"
LOSSLESS_ENCODING = "binary32-shortest-roundtrip-decimal"

NUM_TREES = 64
MAX_DEPTH = 4
LEARNING_RATE = 0.08
L2_LAMBDA = 2.0
MIN_CHILD_HESS = 0.85
COLSAMPLE_K = 20  # Deterministic 20/36 feature subsample per tree


def _deterministic_colsample(tree_idx: int, n_features: int = VERICULL_NUM_FEATURES, k: int = COLSAMPLE_K) -> list[int]:
    scored: list[tuple[int, int]] = []
    for f_idx in range(n_features):
        h = FNV_OFFSET_64
        for b in (tree_idx & 0xFF, (tree_idx >> 8) & 0xFF, 0x56, f_idx & 0xFF):
            h = ((h ^ b) * FNV_PRIME_64) & MASK_64
        scored.append((h, f_idx))
    scored.sort(key=lambda pair: pair[0])
    return sorted(f_idx for _, f_idx in scored[:k])


def serialize_f32(x: float) -> float:
    """Return the shortest decimal float that round-trips to the exact IEEE-754 binary32 value.
    Replaces fixed 7-decimal rounding, which truncated small float32 thresholds after row routing."""
    v = f32(x)
    if v == 0.0:
        return 0.0
    for sig in range(1, 10):
        cand = float(f"{v:.{sig}g}")
        try:
            # A short decimal can lie just beyond FLT_MAX (e.g. 3.4028235e38); try more digits then.
            if f32(cand) == v:
                return cand
        except ValueError:
            continue
    out = float(v)
    if f32(out) != v:
        raise AssertionError(f"float32 round-trip failed for {v!r}")
    return out


# N13 (R5): the one model the `legacy-v4` identity may ever name. It is the published v4 release
# model: its file digest is in every release manifest since 2026-11-11 and its canonical tree
# digest is the RELEASE_MODEL_TREES_SHA256 pinned by the Python, JavaScript and Edge verifiers.
LEGACY_V4_MODEL_SHA256 = "5117d69f85a888710e71d4d2a968e6d5ac2f3679135beb80d223edfebbd1fd9b"


def serialize_threshold(x: float, lossless: bool) -> float:
    """Split threshold encoding. `legacy-v4` keeps the published 7-decimal rounding, because the
    pinned v4 model was serialized that way and other bytes are another model. Lossless binary32
    thresholds belong to `lossless-v4.1` only (N13)."""
    if not lossless:
        return round(float(x), 7)
    return serialize_f32(x)


def serialize_leaf_weight(x: float, lossless: bool) -> float:
    """Leaf weight / base logit encoding: lossless binary32 (N13) or the legacy 7-decimal rounding."""
    if not lossless:
        return round(float(x), 7)
    v = f32(x)
    if v == 0.0:
        return math.copysign(0.0, v)  # keep the sign of a negative-zero weight
    return serialize_f32(v)


def model_raw_logits(base_logit: float, trees: list[dict[str, Any]], X: list[list[float]], rows: list[int]) -> list[float]:
    """Raw float32 logits a deserialized model gives, accumulated exactly as eval_gbdt does."""
    out: list[float] = []
    for r in rows:
        acc = f32(float(base_logit))
        for tree in trees:
            node = 0
            while tree["lc"][node] != -1 and tree["rc"][node] != -1:
                node = tree["lc"][node] if f32(X[r][tree["si"][node]]) < f32(float(tree["sc"][node])) else tree["rc"][node]
            acc = f32(acc + f32(float(tree["bw"][node])))
        out.append(acc)
    return out


def check_raw_logit_equivalence(
    fitted_logits: list[float],
    base_logit: float,
    trees: list[dict[str, Any]],
    X: list[list[float]],
    rows: list[int],
) -> None:
    """Fail unless the JSON-round-tripped model reproduces every fitted raw logit bit for bit (N13)."""
    rt = json.loads(json.dumps({"base": base_logit, "trees": trees}))
    got = model_raw_logits(rt["base"], rt["trees"], X, rows)
    for r, want, have in zip(rows, fitted_logits, got):
        if struct.pack("<f", want) != struct.pack("<f", have):
            raise ValueError(f"Serialized model raw logit drift on row {r}: fitted={want!r} deserialized={have!r}")


def assert_tree_split_equivalence(
    tree: dict[str, Any],
    X: list[list[float]],
    fitted_splits: list[tuple[int, int, list[int], list[int], list[int]]],
    fitted_leaves: dict[int, int],
) -> None:
    """Assert that a JSON-round-tripped tree routes 100% of training rows identically to fitting."""
    rt = json.loads(json.dumps(tree))
    for node_idx, feat_idx, rows, exp_left, exp_right in fitted_splits:
        thresh = f32(rt["sc"][node_idx])
        got_left = [r for r in rows if f32(X[r][feat_idx]) < thresh]
        got_right = [r for r in rows if f32(X[r][feat_idx]) >= thresh]
        if got_left != exp_left or got_right != exp_right:
            raise AssertionError(
                f"Serialized split drift at node {node_idx} feature {feat_idx}: threshold={rt['sc'][node_idx]!r}"
            )
    for r, exp_leaf in fitted_leaves.items():
        node = 0
        while rt["lc"][node] != -1 and rt["rc"][node] != -1:
            f_id = rt["si"][node]
            node = rt["lc"][node] if f32(X[r][f_id]) < f32(rt["sc"][node]) else rt["rc"][node]
        if node != exp_leaf:
            raise AssertionError(f"Serialized tree routed row {r} to leaf {node}, expected {exp_leaf}")


def _sigmoid(x: float) -> float:
    if x >= 0.0:
        z = math.exp(-min(x, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -60.0))
    return z / (1.0 + z)


def _fit_single_tree(
    X: list[list[float]],
    grads: list[float],
    hess: list[float],
    row_indices: list[int],
    allowed_features: list[int],
    max_depth: int = MAX_DEPTH,
    l2_lambda: float = L2_LAMBDA,
    min_child_hess: float = MIN_CHILD_HESS,
    lr: float = LEARNING_RATE,
    lossless: bool = True,
) -> dict[str, Any]:
    si: list[int] = []
    sc: list[float] = []
    lc: list[int] = []
    rc: list[int] = []
    bw: list[float] = []

    def alloc_node() -> int:
        idx = len(si)
        si.append(0)
        sc.append(0.0)
        lc.append(-1)
        rc.append(-1)
        bw.append(0.0)
        return idx

    fitted_splits: list[tuple[int, int, list[int], list[int], list[int]]] = []
    fitted_leaves: dict[int, int] = {}

    def build(node_idx: int, rows: list[int], depth: int) -> None:
        g_sum = sum(grads[r] for r in rows)
        h_sum = sum(hess[r] for r in rows)
        leaf_val = f32(-lr * (g_sum / (h_sum + l2_lambda)))
        bw[node_idx] = leaf_val

        if depth >= max_depth or len(rows) < 6 or len(si) + 2 > VERICULL_MAX_NODES:
            for r in rows:
                fitted_leaves[r] = node_idx
            return

        parent_gain = (g_sum * g_sum) / (h_sum + l2_lambda)
        best_gain = 1e-6
        best_feat = -1
        best_thresh = 0.0
        best_left: list[int] = []
        best_right: list[int] = []

        for f_idx in allowed_features:
            pairs = sorted((X[r][f_idx], r) for r in rows)
            if pairs[0][0] >= pairs[-1][0]:
                continue
            g_l = 0.0
            h_l = 0.0
            for pos in range(len(pairs) - 1):
                val_cur, r_id = pairs[pos]
                val_nxt = pairs[pos + 1][0]
                g_l += grads[r_id]
                h_l += hess[r_id]
                if val_cur == val_nxt:
                    continue
                h_r = h_sum - h_l
                if h_l < min_child_hess or h_r < min_child_hess:
                    continue
                g_r = g_sum - g_l
                cand_thresh = f32(0.5 * (val_cur + val_nxt))
                if not (val_cur < cand_thresh <= val_nxt):
                    cand_thresh = f32(val_nxt)
                gain = 0.5 * (
                    (g_l * g_l) / (h_l + l2_lambda)
                    + (g_r * g_r) / (h_r + l2_lambda)
                    - parent_gain
                )
                if gain > best_gain:
                    best_gain = gain
                    best_feat = f_idx
                    best_thresh = cand_thresh

        if best_feat < 0:
            for r in rows:
                fitted_leaves[r] = node_idx
            return

        best_left = [r for r in rows if f32(X[r][best_feat]) < best_thresh]
        best_right = [r for r in rows if f32(X[r][best_feat]) >= best_thresh]
        if not best_left or not best_right:
            for r in rows:
                fitted_leaves[r] = node_idx
            return

        left_id = alloc_node()
        right_id = alloc_node()
        si[node_idx] = best_feat
        sc[node_idx] = best_thresh
        lc[node_idx] = left_id
        rc[node_idx] = right_id
        fitted_splits.append((node_idx, best_feat, list(rows), best_left, best_right))

        build(left_id, best_left, depth + 1)
        build(right_id, best_right, depth + 1)

    root = alloc_node()
    build(root, row_indices, 0)
    tree_out = {
        "num_nodes": len(si),
        "si": si,
        "sc": [serialize_threshold(x, lossless) for x in sc],
        "lc": lc,
        "rc": rc,
        "bw": [serialize_leaf_weight(x, lossless) for x in bw],
    }
    assert_tree_split_equivalence(tree_out, X, fitted_splits, fitted_leaves)
    return tree_out


def fit_gbdt_ensemble(
    X: list[list[float]], y: list[int], train_rows: list[int], lossless: bool = True
) -> tuple[float, list[dict[str, Any]]]:
    pos = sum(y[r] for r in train_rows)
    tot = len(train_rows)
    p0 = min(max(pos / max(1, tot), 0.01), 0.99)
    base_logit = f32(math.log(p0 / (1.0 - p0)))

    # Normalize rounded float32 constants identically to JSON serialization before updating logits
    logits = [float(base_logit) for _ in range(len(X))]
    trees: list[dict[str, Any]] = []

    for t_idx in range(NUM_TREES):
        grads = [0.0] * len(X)
        hess = [0.0] * len(X)
        for r in train_rows:
            p = _sigmoid(logits[r])
            grads[r] = p - float(y[r])
            hess[r] = max(1e-5, p * (1.0 - p))

        cols = _deterministic_colsample(t_idx)
        tree = _fit_single_tree(X, grads, hess, train_rows, cols, lossless=lossless)
        # Re-pack tree weights via f32 so training progression matches IEEE-754 float32 inference
        tree["sc"] = [f32(v) for v in tree["sc"]]
        tree["bw"] = [f32(v) for v in tree["bw"]]
        trees.append(tree)

        for r in train_rows:
            node = 0
            while tree["lc"][node] != -1 and tree["rc"][node] != -1:
                f_id = tree["si"][node]
                node = tree["lc"][node] if f32(X[r][f_id]) < f32(tree["sc"][node]) else tree["rc"][node]
            logits[r] = float(f32(logits[r] + f32(tree["bw"][node])))

    serializable_trees = [
        {
            "num_nodes": tr["num_nodes"],
            "si": tr["si"],
            "sc": [serialize_threshold(v, lossless) for v in tr["sc"]],
            "lc": tr["lc"],
            "rc": tr["rc"],
            "bw": [serialize_leaf_weight(v, lossless) for v in tr["bw"]],
        }
        for tr in trees
    ]
    serialized_base = serialize_leaf_weight(base_logit, lossless)
    if lossless:
        # Training already accumulated exactly these float32 values; the deployed model must too.
        check_raw_logit_equivalence([logits[r] for r in train_rows], serialized_base, serializable_trees, X, train_rows)
    return serialized_base, serializable_trees


def compute_auroc(labels: list[int], probs: list[float]) -> float:
    pos_scores = [p for y_i, p in zip(labels, probs) if y_i == 1]
    neg_scores = [p for y_i, p in zip(labels, probs) if y_i == 0]
    if not pos_scores or not neg_scores:
        return 0.0
    wins = 0.0
    for ps in pos_scores:
        for ns in neg_scores:
            if ps > ns:
                wins += 1.0
            elif ps == ns:
                wins += 0.5
    return wins / (len(pos_scores) * len(neg_scores))


def main() -> int:
    ap = argparse.ArgumentParser(description="Train Vericull v4.0.0 VCSF-36 64-tree GBDT classifier")
    ap.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="Input JSONL benchmark corpus")
    ap.add_argument("--out", type=Path, default=None, help="Output JSON model path")
    ap.add_argument(
        "--format",
        choices=(FORMAT_LEGACY, FORMAT_LOSSLESS),
        default=FORMAT_LEGACY,
        help="legacy-v4 reproduces the pinned v4 model only; lossless-v4.1 writes a new, losslessly serialized model",
    )
    args = ap.parse_args()
    lossless = args.format == FORMAT_LOSSLESS
    if args.out is None:
        args.out = LOSSLESS_DEFAULT_OUT if lossless else DEFAULT_OUT
    if lossless and any(args.out.resolve() == pinned.resolve() for pinned in LEGACY_PINNED_MODELS):
        raise SystemExit(f"refusing to write a {LOSSLESS_VERSION} model over the pinned legacy model {args.out}")

    raw_bytes = args.corpus.read_bytes()
    corpus_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    records = [json.loads(line) for line in raw_bytes.decode("utf-8").splitlines() if line.strip()]
    if len(records) < 100:
        raise RuntimeError(f"Corpus too small: {len(records)} records")

    X: list[list[float]] = []
    y: list[int] = []
    fixture_ids: list[str] = []

    for rec in records:
        lang = infer_lang_code(rec["file_path"], rec.get("language"))
        sw = sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], lang)
        X.append(extract_features_36(rec, sw))
        y.append(int(rec["label"]))
        fixture_ids.append(str(rec["fixture_id"]))

    # Strict fixture-grouped 5-fold assignment (sorted unique fixture_ids -> fold = idx % 5)
    unique_fixtures = sorted(set(fixture_ids))
    fixture_to_fold = {fx: (idx % 5) for idx, fx in enumerate(unique_fixtures)}
    row_folds = [fixture_to_fold[fx] for fx in fixture_ids]

    oof_probs = [0.0] * len(records)
    oof_actions = [0] * len(records)
    fold_summaries: list[dict[str, Any]] = []

    for fold in range(5):
        train_rows = [i for i, fl in enumerate(row_folds) if fl != fold]
        val_rows = [i for i, fl in enumerate(row_folds) if fl == fold]
        train_fx = {fixture_ids[i] for i in train_rows}
        val_fx = {fixture_ids[i] for i in val_rows}
        if train_fx & val_fx:
            raise RuntimeError(f"Leakage detected in fold {fold}")

        base_logit_f, trees_f = fit_gbdt_ensemble(X, y, train_rows, lossless=lossless)
        fold_correct = 0
        for r in val_rows:
            ev = eval_gbdt(trees_f, base_logit_f, X[r])
            oof_probs[r] = float(ev["tp_probability_raw"])
            oof_actions[r] = int(ev["router_action"])
            pred = 1 if oof_probs[r] >= 0.50 else 0
            if pred == y[r]:
                fold_correct += 1

        fold_auroc = compute_auroc([y[r] for r in val_rows], [oof_probs[r] for r in val_rows])
        fold_summaries.append(
            {
                "fold": fold,
                "val_records": len(val_rows),
                "val_fixtures": len(val_fx),
                "accuracy": round(fold_correct / len(val_rows), 4),
                "auroc": round(fold_auroc, 4),
            }
        )

    # Aggregate OOF metrics across all 480 records
    tp_05 = sum(1 for y_i, p in zip(y, oof_probs) if y_i == 1 and p >= 0.50)
    tn_05 = sum(1 for y_i, p in zip(y, oof_probs) if y_i == 0 and p < 0.50)
    fp_05 = sum(1 for y_i, p in zip(y, oof_probs) if y_i == 0 and p >= 0.50)
    fn_05 = sum(1 for y_i, p in zip(y, oof_probs) if y_i == 1 and p < 0.50)

    accuracy = (tp_05 + tn_05) / len(y)
    precision = tp_05 / max(1, tp_05 + fp_05)
    recall = tp_05 / max(1, tp_05 + fn_05)
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    auroc = compute_auroc(y, oof_probs)
    brier = sum((p - float(y_i)) ** 2 for y_i, p in zip(y, oof_probs)) / len(y)

    neg_total = sum(1 for y_i in y if y_i == 0)
    pos_total = sum(1 for y_i in y if y_i == 1)
    false_escalate = sum(1 for y_i, act in zip(y, oof_actions) if y_i == 0 and act == 2) / max(1, neg_total)
    tp_retained = sum(1 for y_i, act in zip(y, oof_actions) if y_i == 1 and act >= 1) / max(1, pos_total)

    # Fit final 64-tree production model on all 480 records
    all_rows = list(range(len(records)))
    final_base_logit, final_trees = fit_gbdt_ensemble(X, y, all_rows, lossless=lossless)

    # Count distinct features split across the 64 trees
    split_hist: dict[str, int] = {}
    total_nodes = 0
    for tr in final_trees:
        total_nodes += tr["num_nodes"]
        for n_i in range(tr["num_nodes"]):
            if tr["lc"][n_i] != -1 and tr["rc"][n_i] != -1:
                fname = FEATURE_NAMES_36[tr["si"][n_i]]
                split_hist[fname] = split_hist.get(fname, 0) + 1

    model_doc = {
        "schema": "vericull.gbdt-router.v4",
        "version": LOSSLESS_VERSION if lossless else LEGACY_VERSION,
        **({"parameter_encoding": LOSSLESS_ENCODING} if lossless else {}),
        "feature_schema": "VCSF-36",
        "num_features": VERICULL_NUM_FEATURES,
        "feature_names": FEATURE_NAMES_36,
        "num_trees": len(final_trees),
        "max_depth": MAX_DEPTH,
        "max_nodes_per_tree": VERICULL_MAX_NODES,
        "total_nodes": total_nodes,
        "learning_rate": LEARNING_RATE,
        "l2_lambda": L2_LAMBDA,
        "colsample_per_tree": COLSAMPLE_K,
        "thresholds": {
            "cull_below": 0.30,
            "escalate_at_or_above": 0.70,
        },
        "training_corpus": {
            "path": "corpus/vericull_benchmark_v4.jsonl",
            "sha256": corpus_sha256,
            "records": len(records),
            "fixtures": len(unique_fixtures),
            "positives": pos_total,
            "negatives": neg_total,
            "cv_scheme": "fixture_grouped_5fold",
            "evidence_origin": sorted({rec.get("evidence_origin", "unspecified") for rec in records}),
        },
        "cv_metrics_5fold_oof": {
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "auroc": round(auroc, 4),
            "brier_score": round(brier, 4),
            "false_escalate_rate_at_070": round(false_escalate, 4),
            "tp_retained_above_cull_030": round(tp_retained, 4),
            "folds": fold_summaries,
        },
        "active_split_features_count": len(split_hist),
        "top_split_features": dict(sorted(split_hist.items(), key=lambda kv: (-kv[1], kv[0]))[:16]),
        "base_score_logit": final_base_logit,
        "trees": final_trees,
    }

    serialized = json.dumps(model_doc, indent=2) + "\n"
    # N13 (R5): the historical identity is bound to the historical bytes. Training any other
    # corpus or parameters under `legacy-v4` is refused whether or not the destination exists,
    # so different parameters can never be labeled with the published version.
    if not lossless and hashlib.sha256(serialized.encode("utf-8")).hexdigest() != LEGACY_V4_MODEL_SHA256:
        raise SystemExit(
            f"refusing to write a {LEGACY_VERSION} model whose bytes are not the published v4 model "
            f"(sha256 {LEGACY_V4_MODEL_SHA256}); train a new model with --format {FORMAT_LOSSLESS}"
        )
    if args.out.exists():
        existing = args.out.read_bytes()
        if existing != serialized.encode("utf-8"):
            # Never overwrite a different model under the same path: a changed model needs a new version.
            try:
                prior_version = json.loads(existing.decode("utf-8")).get("version")
            except (UnicodeDecodeError, ValueError):
                prior_version = None
            raise SystemExit(
                f"refusing to overwrite {args.out} (version {prior_version!r}) with different {model_doc['version']} bytes; "
                "write a new model version to a new path"
            )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(serialized, encoding="utf-8")
    out_sha = hashlib.sha256(args.out.read_bytes()).hexdigest()

    print(
        f"OK  Trained {model_doc['version']} -> {args.out.relative_to(ROOT) if args.out.resolve().is_relative_to(ROOT) else args.out} "
        f"({len(final_trees)} trees, {total_nodes} nodes, {len(split_hist)}/36 active features, "
        f"5-fold fixture-grouped OOF acc={accuracy:.4f}, F1={f1:.4f}, AUROC={auroc:.4f}, Brier={brier:.4f}, sha256={out_sha[:16]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
