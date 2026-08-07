#!/usr/bin/env python3
"""
train_logistic_regression.py — Logistic Regression on the domain dataset.

LR is a strong baseline: fast to train on the full 100M rows, fully
interpretable via coefficients, and well-suited to the dense numerical
feature space we extract in domain_features.py. A scaler is mandatory
here — LR is sensitive to feature magnitudes.

Default flow (run after `python domain_features.py`):
  python train_logistic_regression.py
  python train_logistic_regression.py --sample 2000000
  python train_logistic_regression.py --fast

Outputs (always uniquely named, never collide with the other models):
  models/domain_logistic_regression.pkl
  models/training_report_logistic_regression.json
  models/training_report_logistic_regression.txt
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import RandomizedSearchCV, StratifiedKFold
from sklearn.preprocessing import StandardScaler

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

ALGO          = "logistic_regression"
ALGO_LABEL    = "Logistic Regression"
DEFAULT_FEAT  = "data/feature_extracted.csv"
DEFAULT_INPUT = "data/domains_dataset.csv"


def _load_or_extract(args) -> tuple:
    """Prefer the cached features CSV; fall back to live extraction."""
    feat_csv = Path(args.features_csv) if args.features_csv else None
    if feat_csv and feat_csv.exists():
        X, y, _ = load_cached_features(feat_csv, sample=args.sample)
        return X, y, len(y)
    if feat_csv:
        print(f"\n[warn] Cached features {feat_csv} not found.")
        print(f"[warn] Falling back to on-the-fly extraction from {args.input}.")
        print(f"[warn] Tip: run `python domain_features.py --out {feat_csv}` once "
              f"to avoid this on every model run.")
    df = load_dataset(args.input, sample=args.sample)
    X, y = build_feature_matrix(df)
    return X, y, len(df)


# ── Hyperparameter search space ───────────────────────────────────
# saga handles l1/l2/elasticnet at scale. liblinear is faster for
# moderate datasets but only supports l1/l2. RandomizedSearchCV picks
# the combination that maximises F1 on the held-out folds.
PARAM_GRID = {
    "C":            [0.01, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0],
    "penalty":      ["l1", "l2"],
    "solver":       ["liblinear", "saga"],
    "class_weight": ["balanced", None, {0: 1, 1: 2}, {0: 1, 1: 3}],
    "max_iter":     [200, 500, 1000],
}


def main() -> None:
    p = argparse.ArgumentParser(description=f"Train a {ALGO_LABEL} domain classifier")
    p.add_argument("--features-csv", default=DEFAULT_FEAT,
                   help=f"Pre-extracted features CSV (default: {DEFAULT_FEAT}). "
                        f"Produced by `python domain_features.py`.")
    p.add_argument("--input", default=DEFAULT_INPUT,
                   help=f"Source CSV used only when --features-csv is missing "
                        f"(default: {DEFAULT_INPUT}).")
    p.add_argument("--sample", type=int, default=None,
                   help="Limit to first N rows (default: full dataset)")
    p.add_argument("--cv", type=int, default=5)
    p.add_argument("--n-iter", type=int, default=20)
    p.add_argument("--fast", action="store_true",
                   help="Quick run: sample=200k, n_iter=8, cv=3")
    p.add_argument("--out-dir", default="models")
    args = p.parse_args()

    if args.fast:
        args.sample = args.sample or 200_000
        args.n_iter = 8
        args.cv = 3
        print("[!] FAST MODE")

    print("=" * 70)
    print(f"  {ALGO_LABEL} — Domain Classifier")
    print("=" * 70)
    print(f"  Features  : {args.features_csv}")
    print(f"  Sample    : {args.sample or 'full'}")
    print(f"  CV folds  : {args.cv}     n_iter: {args.n_iter}")
    print(f"  Output dir: {args.out_dir}")

    # 1. Load features (cached preferred, source CSV fallback)
    X, y, total_rows = _load_or_extract(args)

    # 2. Train/test split (80/20 stratified)
    X_train, X_test, y_train, y_test = split_dataset(X, y, test_size=0.20)
    print(f"[split] train={len(X_train):,}  test={len(X_test):,}")

    # 3. Scale features — LR converges much faster on standardised inputs.
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    # 4. Hyperparameter search
    print(f"\n[search] RandomizedSearchCV  n_iter={args.n_iter}  cv={args.cv}")
    skf = StratifiedKFold(n_splits=args.cv, shuffle=True, random_state=42)
    search = RandomizedSearchCV(
        estimator=LogisticRegression(random_state=42),
        param_distributions=PARAM_GRID,
        n_iter=args.n_iter,
        cv=skf,
        scoring="f1",
        n_jobs=-1,
        random_state=42,
        verbose=1,
        refit=True,
        error_score="raise",
    )
    t0 = time.time()
    search.fit(X_train_s, y_train)
    print(f"[search] best CV F1 = {search.best_score_:.4f}  ({time.time() - t0:.0f}s)")
    print(f"[search] best params = {search.best_params_}")

    # 5. Evaluate + tune threshold
    metrics   = evaluate(ALGO_LABEL, search.best_estimator_, X_test_s, y_test)
    threshold = tune_threshold(search.best_estimator_, X_test_s, y_test, target_precision=0.95)

    # 6. Save artefacts (uniquely named per algo so no other trainer can clobber them)
    save_model(
        out_dir=args.out_dir,
        algo=ALGO,
        model=search.best_estimator_,
        threshold=threshold,
        scaler=scaler,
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
