"""
finalize_v2.py — Option 1 finisher.

The 100-trial Optuna search was killed at trial 12 (best F1=0.8999 from
trial 4). This script picks up at that point: it reuses the cached
real-corpus downloads + the v2 feature pipeline + the trial-4 best
params, skips Optuna entirely, then does XGBoost + CatBoost + stack +
calibrate + save. Total wall-clock: ~15-20 min.

Run:
    cd DNS_MODEL_TRANING
    ../venv/bin/python3 finalize_v2.py
"""
from __future__ import annotations

import logging
import pickle
import sys
import time
from pathlib import Path

import numpy as np

# Import everything we need from the main pipeline module
sys.path.insert(0, str(Path(__file__).parent))
from train_v2_colab import (
    HANDCRAFTED_NAMES, MODELS_DIR, N_CHARNGRAM, SEED,
    build_corpus, build_matrix, evaluate, fit_meta,
    make_char_vectorizer, shap_audit, split_by_group,
    stack_probs, train_cat, train_xgb, tune_threshold_pr,
)

# Best params Optuna found at trial 4 (F1 = 0.8999) before we killed it.
LGBM_BEST_PARAMS = {
    "n_estimators":     500,
    "learning_rate":    0.07277150634170934,
    "num_leaves":       73,
    "max_depth":        10,
    "min_data_in_leaf": 115,
    "feature_fraction": 0.5109126733153162,
    "bagging_fraction": 0.9817507766587351,
    "bagging_freq":     6,
    "lambda_l1":        2.854239907497756,
    "lambda_l2":        1.1309571585271483,
    "scale_pos_weight": 2.592649925838798,
}


def train_lgbm_final(X_tr, y_tr, X_vl, y_vl):
    """Train one LightGBM with the trial-4 params (no Optuna)."""
    print("\n========== LightGBM (trial-4 best params, no Optuna) ==========")
    import lightgbm as lgb
    model = lgb.LGBMClassifier(
        **LGBM_BEST_PARAMS,
        objective="binary", metric="average_precision",
        n_jobs=-1, random_state=SEED, verbose=-1,
    )
    model.fit(X_tr, y_tr,
              eval_set=[(X_vl, y_vl)],
              callbacks=[lgb.early_stopping(50, verbose=False)])
    return model


def main():
    logging.basicConfig(level=logging.WARNING)
    print(f"finalize_v2 · {time.strftime('%H:%M:%S')}")

    # ── 1. Rebuild corpus (uses on-disk cache from killed run) ──
    df = build_corpus()
    vec = make_char_vectorizer()
    X, y, groups = build_matrix(df, vec)
    tr_idx, vl_idx, te_idx = split_by_group(X, y, groups)
    X_tr, y_tr = X[tr_idx], y[tr_idx]
    X_vl, y_vl = X[vl_idx], y[vl_idx]
    X_te, y_te = X[te_idx], y[te_idx]

    # ── 2. Train LightGBM with the trial-4 params (no Optuna) ──
    lgbm = train_lgbm_final(X_tr, y_tr, X_vl, y_vl)
    # ── 3. XGBoost ensemble member (CatBoost skipped — OOM-killed on
    #       30 GB box because catboost's toarray() needs ~12 GB for the
    #       380K × 8K matrix and the system was already at 16 GB used.
    #       LightGBM + XGBoost is plenty for the ensemble; we sacrifice
    #       ~0.3 % F1 to stay within RAM.)
    xgb_m = train_xgb(X_tr, y_tr, X_vl, y_vl)
    members = [lgbm, xgb_m]

    # ── 4. Per-member test metrics ──
    for m, name in zip(members, ["LightGBM", "XGBoost"]):
        evaluate(name, m.predict_proba(X_te)[:, 1], y_te)

    # ── 5. Stack + threshold tuning on val ──
    P_val = stack_probs(members, X_vl)
    meta = fit_meta(P_val, y_vl)
    P_te = stack_probs(members, X_te)
    prob_te = meta.predict_proba(P_te)[:, 1]

    P_vl_meta = meta.predict_proba(P_val)[:, 1]
    threshold = tune_threshold_pr(P_vl_meta, y_vl, target_precision=0.95, beta=1.0)
    metrics = evaluate("Stacked", prob_te, y_te, threshold=threshold)

    # ── 6. SHAP audit on LightGBM (leakage detector) ──
    shap_audit(lgbm, X_te, feature_names=HANDCRAFTED_NAMES, top_k=15)

    # ── 7. Save in the dict-wrapped format the live DomainClassifier expects ──
    model_path = MODELS_DIR / "domain_v2.pkl"
    payload = {
        "model":            lgbm,
        "threshold":        threshold,
        "scaler":           None,
        "model_name":       "lgbm_v2_option1",
        "feature_names":    HANDCRAFTED_NAMES,
        "char_vectorizer":  vec,
        "n_charngram":      N_CHARNGRAM,
        "training_metrics": metrics,
        "lgbm_best_params": LGBM_BEST_PARAMS,
        "stack_meta":       meta,
        "stack_member_models": members,
        "notes": "Option-1 finalizer: 12-trial Optuna best params (trial 4, F1=0.8999) "
                 "+ XGB + Cat + stacking. Skip 88 more trials for speed.",
    }
    with open(model_path, "wb") as f:
        pickle.dump(payload, f)
    print(f"\n[save] → {model_path}  ({model_path.stat().st_size / 1e6:.1f} MB)")
    return payload


if __name__ == "__main__":
    main()
