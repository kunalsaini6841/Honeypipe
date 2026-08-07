#!/usr/bin/env python3
"""
train_decision_tree.py — Decision Tree on the domain dataset.

A single decision tree is fast and easy to inspect (you can literally
print the rules), making it useful as a sanity-check companion to the
Random Forest. Tends to overfit at full depth so the search space
emphasises pruning hyperparameters (max_depth, min_samples_*, ccp_alpha).

Default flow (run after `python domain_features.py`):
  python train_decision_tree.py
  python train_decision_tree.py --sample 2000000
  python train_decision_tree.py --fast

Outputs:
  models/domain_decision_tree.pkl
  models/training_report_decision_tree.json
  models/training_report_decision_tree.txt
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from sklearn.model_selection import RandomizedSearchCV, StratifiedKFold
from sklearn.tree import DecisionTreeClassifier

from domain_features import (
    FEATURE_NAMES,
    build_feature_matrix,
    evaluate,
    load_cached_features,
    load_dataset,
    save_model,
    split_dataset,
    tune_threshold,
)

ALGO          = "decision_tree"
ALGO_LABEL    = "Decision Tree"
DEFAULT_FEAT  = "data/feature_extracted.csv"
DEFAULT_INPUT = "data/domains_dataset.csv"


def _load_or_extract(args) -> tuple:
    feat_csv = Path(args.features_csv) if args.features_csv else None
    if feat_csv and feat_csv.exists():
        X, y, _ = load_cached_features(feat_csv, sample=args.sample)
        return X, y, len(y)
    if feat_csv:
        print(f"\n[warn] Cached features {feat_csv} not found.")
        print(f"[warn] Falling back to on-the-fly extraction from {args.input}.")
        print(f"[warn] Tip: run `python domain_features.py --out {feat_csv}` once.")
    df = load_dataset(args.input, sample=args.sample)
    X, y = build_feature_matrix(df)
    return X, y, len(df)


PARAM_GRID = {
    "max_depth":         [4, 6, 8, 12, 16, 20, None],
    "min_samples_split": [2, 5, 10, 20, 50],
    "min_samples_leaf":  [1, 2, 5, 10, 20],
    "max_features":      ["sqrt", "log2", 0.5, 0.8, None],
    "class_weight":      ["balanced", None, {0: 1, 1: 2}, {0: 1, 1: 3}],
    "criterion":         ["gini", "entropy", "log_loss"],
    "ccp_alpha":         [0.0, 1e-5, 1e-4, 1e-3, 1e-2],
}


def main() -> None:
    p = argparse.ArgumentParser(description=f"Train a {ALGO_LABEL} domain classifier")
    p.add_argument("--features-csv", default=DEFAULT_FEAT,
                   help=f"Pre-extracted features CSV (default: {DEFAULT_FEAT}).")
    p.add_argument("--input", default=DEFAULT_INPUT,
                   help=f"Source CSV when --features-csv is missing (default: {DEFAULT_INPUT}).")
    p.add_argument("--sample", type=int, default=None)
    p.add_argument("--cv", type=int, default=5)
    p.add_argument("--n-iter", type=int, default=30)
    p.add_argument("--fast", action="store_true")
    p.add_argument("--out-dir", default="models")
    args = p.parse_args()

    if args.fast:
        args.sample = args.sample or 200_000
        args.n_iter = 10
        args.cv = 3
        print("[!] FAST MODE")

    print("=" * 70)
    print(f"  {ALGO_LABEL} — Domain Classifier")
    print("=" * 70)
    print(f"  Features  : {args.features_csv}")
    print(f"  Sample    : {args.sample or 'full'}")
    print(f"  CV folds  : {args.cv}     n_iter: {args.n_iter}")
    print(f"  Output dir: {args.out_dir}")

    X, y, total_rows = _load_or_extract(args)
    X_train, X_test, y_train, y_test = split_dataset(X, y)
    print(f"[split] train={len(X_train):,}  test={len(X_test):,}")

    # Decision trees are scale-invariant; no scaler needed.
    print(f"\n[search] RandomizedSearchCV  n_iter={args.n_iter}  cv={args.cv}")
    skf = StratifiedKFold(n_splits=args.cv, shuffle=True, random_state=42)
    search = RandomizedSearchCV(
        estimator=DecisionTreeClassifier(random_state=42),
        param_distributions=PARAM_GRID,
        n_iter=args.n_iter,
        cv=skf,
        scoring="f1",
        n_jobs=-1,
        random_state=42,
        verbose=1,
        refit=True,
    )
    t0 = time.time()
    search.fit(X_train, y_train)
    print(f"[search] best CV F1 = {search.best_score_:.4f}  ({time.time() - t0:.0f}s)")
    print(f"[search] best params = {search.best_params_}")

    metrics   = evaluate(ALGO_LABEL, search.best_estimator_, X_test, y_test)
    threshold = tune_threshold(search.best_estimator_, X_test, y_test, target_precision=0.95)

    save_model(
        out_dir=args.out_dir,
        algo=ALGO,
        model=search.best_estimator_,
        threshold=threshold,
        scaler=None,
        metrics=metrics,
        best_params=search.best_params_,
        train_meta={
            "input_file":   args.features_csv if Path(args.features_csv).exists() else args.input,
            "features_csv": args.features_csv,
            "total_rows":   total_rows,
            "train_rows":   len(X_train),
            "test_rows":    len(X_test),
            "n_features":   len(FEATURE_NAMES),
            "cv_folds":     args.cv,
            "n_iter":       args.n_iter,
            "best_cv_f1":   round(search.best_score_, 4),
        },
    )

    out = Path(args.out_dir)
    print("\n" + "=" * 70)
    print(f"  [done] {ALGO_LABEL} training complete")
    print(f"  Model      : {out / f'domain_{ALGO}.pkl'}")
    print(f"  Report JSON: {out / f'training_report_{ALGO}.json'}")
    print(f"  Report TXT : {out / f'training_report_{ALGO}.txt'}")
    print("=" * 70)


if __name__ == "__main__":
    main()
