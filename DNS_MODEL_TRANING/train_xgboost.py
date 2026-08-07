#!/usr/bin/env python3
"""
train_xgboost.py — XGBoost on the domain dataset.

Gradient-boosted trees with the histogram backend (tree_method='hist')
scale to the full 100M-row dataset on commodity hardware in a few
hours. Usually the highest F1 of the four models, at the cost of
slower training than RF and harder hyperparameter tuning.

Default flow (run after `python domain_features.py`):
  python train_xgboost.py
  python train_xgboost.py --sample 2000000
  python train_xgboost.py --fast

Outputs:
  models/domain_xgboost.pkl
  models/training_report_xgboost.json
  models/training_report_xgboost.txt
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from sklearn.model_selection import RandomizedSearchCV, StratifiedKFold

try:
    from xgboost import XGBClassifier
except ImportError:
    print("[error] xgboost is not installed. Run: pip install xgboost", file=sys.stderr)
    raise SystemExit(1)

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

ALGO          = "xgboost"
ALGO_LABEL    = "XGBoost"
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
    "n_estimators":     [100, 200, 300, 500],
    "max_depth":        [3, 4, 5, 6, 8],
    "learning_rate":    [0.01, 0.05, 0.1, 0.2],
    "subsample":        [0.6, 0.7, 0.8, 0.9, 1.0],
    "colsample_bytree": [0.5, 0.6, 0.7, 0.8, 1.0],
    "min_child_weight": [1, 3, 5, 7],
    "gamma":            [0, 0.1, 0.2, 0.5],
    "reg_alpha":        [0, 0.01, 0.1, 1.0],
    "reg_lambda":       [0.5, 1.0, 2.0, 5.0],
    "scale_pos_weight": [1, 2, 3],
}


def main() -> None:
    p = argparse.ArgumentParser(description=f"Train an {ALGO_LABEL} domain classifier")
    p.add_argument("--features-csv", default=DEFAULT_FEAT,
                   help=f"Pre-extracted features CSV (default: {DEFAULT_FEAT}).")
    p.add_argument("--input", default=DEFAULT_INPUT,
                   help=f"Source CSV when --features-csv is missing (default: {DEFAULT_INPUT}).")
    p.add_argument("--sample", type=int, default=None)
    p.add_argument("--cv", type=int, default=5)
    p.add_argument("--n-iter", type=int, default=25)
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

    # Default scale_pos_weight from the actual class ratio so the
    # search starts from a sensible baseline.
    pos_ratio = (y_train == 0).sum() / max((y_train == 1).sum(), 1)

    base = XGBClassifier(
        random_state=42,
        n_jobs=-1,
        eval_metric="logloss",
        tree_method="hist",         # 100M-row friendly
        scale_pos_weight=pos_ratio,
    )

    print(f"\n[search] RandomizedSearchCV  n_iter={args.n_iter}  cv={args.cv}")
    skf = StratifiedKFold(n_splits=args.cv, shuffle=True, random_state=42)
    search = RandomizedSearchCV(
        estimator=base,
        param_distributions=PARAM_GRID,
        n_iter=args.n_iter,
        cv=skf,
        scoring="f1",
        # XGBoost already parallelises internally; outer = 1 to avoid
        # over-subscription of cores.
        n_jobs=1,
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
