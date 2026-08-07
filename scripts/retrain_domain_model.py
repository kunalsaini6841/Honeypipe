#!/usr/bin/env python3
"""
retrain_domain_model.py
───────────────────────
Active-learning retrain step for the XGBoost domain classifier.

What it does
────────────
1. Loads the current production model from
   ``models/dns_xgboost_advanced_model_weighted.pkl``.
2. Reads every row in ``output/ml_feedback.sqlite`` (one per analyst
   judgement on a domain — see :mod:`analyzer.ml_feedback`).
3. Extracts features for those domains using the same
   :func:`analyzer.domain_classifier.extract_features` the live
   classifier uses.
4. Fine-tunes the existing model on the feedback set, with each
   feedback row weighted ``5×`` so the analyst signal isn't diluted by
   prior training data.
5. Saves the retuned model alongside the existing one with a UTC
   timestamp suffix. If ``--swap`` is passed AND the new model's
   feedback-set accuracy is higher than the old one's, the new file
   replaces the production path (the old one moves to ``.prev``).

Convergence
───────────
The script prints two numbers per run:

  before_acc — fraction of feedback rows the OLD model already labels
               the way the analyst says.
  after_acc  — same fraction for the FRESHLY trained model.

When ``after_acc`` is consistently > ``before_acc``, the loop is
working. When they're equal and high, the feedback queue has been
absorbed.

Usage
─────
  python3 scripts/retrain_domain_model.py
  python3 scripts/retrain_domain_model.py --swap         # replace prod
  python3 scripts/retrain_domain_model.py --dry-run      # don't write
  python3 scripts/retrain_domain_model.py --min-feedback 50   # gate

Schedule (cron)
───────────────
  # Nightly retrain at 03:30 — only swaps if accuracy actually improved
  30 3 * * *  /home/adar/Desktop/project_honeypot-v7/scripts/retrain_domain_model.py --swap --min-feedback 20
"""
from __future__ import annotations

import argparse
import logging
import pickle
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import numpy as np                          # noqa: E402
from analyzer.domain_classifier import extract_features, FEATURE_NAMES, LABELS  # noqa: E402
from analyzer.ml_feedback import MLFeedbackStore                                # noqa: E402

DEFAULT_MODEL = HERE / "models" / "dns_xgboost_advanced_model_weighted.pkl"
LABEL_TO_INT  = {L: i for i, L in enumerate(LABELS)}
FEEDBACK_WEIGHT = 5.0


def _load_model(path: Path):
    """Open the pickled XGBoost classifier — same format the live
    ``DomainClassifier`` consumes (joblib-saved dict wrapper carrying
    {"model": XGBClassifier, "labels": [...], "feature_names": [...]})."""
    try:
        import joblib
        obj = joblib.load(path)
    except Exception:
        with open(path, "rb") as f:
            obj = pickle.load(f)
    return obj


def _unwrap(obj):
    """Return (estimator, wrapper) where wrapper is the metadata dict if
    the file is dict-wrapped, else None."""
    if isinstance(obj, dict) and "model" in obj:
        return obj["model"], obj
    return obj, None


def _save_model(model, path: Path, wrapper: dict | None = None):
    """Save preserving the dict-wrapped format when one was present."""
    payload = model if wrapper is None else {**wrapper, "model": model}
    try:
        import joblib
        joblib.dump(payload, path)
    except Exception:
        with open(path, "wb") as f:
            pickle.dump(payload, f)


def _predict_labels(model, X: np.ndarray) -> np.ndarray:
    """Return integer class predictions, regardless of whether the
    pickled object is an XGBClassifier (.predict) or a raw Booster
    (.predict returns probability matrix)."""
    if hasattr(model, "predict_proba"):
        proba = model.predict_proba(X)
        return np.asarray(proba).argmax(axis=1)
    pred = model.predict(X)
    pred = np.asarray(pred)
    if pred.ndim == 2:           # softprob output → take argmax
        return pred.argmax(axis=1)
    return pred.astype(int)


def main() -> int:
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--model", default=str(DEFAULT_MODEL),
                   help="path to the existing pickled model")
    p.add_argument("--feedback-db",
                   default=str(HERE / "output" / "ml_feedback.sqlite"),
                   help="SQLite file populated by /api/ml/feedback")
    p.add_argument("--min-feedback", type=int, default=10,
                   help="skip the retrain when the feedback table has "
                        "fewer than N rows (default: 10)")
    p.add_argument("--rounds", type=int, default=20,
                   help="boosting rounds for the fine-tune step")
    p.add_argument("--swap", action="store_true",
                   help="when the new model's feedback accuracy is "
                        "STRICTLY higher than the old one's, replace "
                        "the production model file. Old file is kept "
                        "as <name>.prev")
    p.add_argument("--dry-run", action="store_true",
                   help="evaluate + log only; don't write any files")
    args = p.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname).1s %(name)s · %(message)s",
        datefmt="%H:%M:%S",
    )
    log = logging.getLogger("retrain")

    # ── Load feedback ──
    store = MLFeedbackStore({}, log, output_dir=Path(args.feedback_db).parent)
    rows = store.export_training_rows()
    log.info("loaded %d feedback row(s) from %s", len(rows), args.feedback_db)
    if len(rows) < args.min_feedback:
        log.info("below --min-feedback=%d — nothing to do",
                 args.min_feedback)
        return 0

    domains = [r["domain"] for r in rows]
    labels  = [r["label"]  for r in rows]
    bad = [(d, L) for d, L in zip(domains, labels) if L not in LABEL_TO_INT]
    if bad:
        log.warning("dropping %d row(s) with unrecognised labels: %s",
                    len(bad), bad[:3])
    pairs = [(d, L) for d, L in zip(domains, labels) if L in LABEL_TO_INT]
    if not pairs:
        log.info("no usable feedback rows")
        return 0
    X = np.asarray([extract_features(d) for d, _ in pairs], dtype=np.float32)
    y = np.asarray([LABEL_TO_INT[L]    for _, L in pairs], dtype=np.int32)
    w = np.full(len(y), FEEDBACK_WEIGHT, dtype=np.float32)
    log.info("feature matrix: X=%s y=%s class_counts=%s",
             X.shape, y.shape,
             {L: int((y == i).sum()) for i, L in enumerate(LABELS)})

    # ── Load model + baseline accuracy ──
    model_path = Path(args.model)
    if not model_path.exists():
        log.error("model file not found: %s", model_path)
        return 2
    log.info("loading model from %s", model_path)
    loaded = _load_model(model_path)
    old, wrapper = _unwrap(loaded)
    # xgboost 1.x → 2.x added the `device` attribute on XGBModel.
    # Pickles written by the older runtime miss it, and the newer
    # runtime's get_params() explodes when it tries to introspect.
    # Set a benign default so the sklearn-API fit() path keeps working.
    if not hasattr(old, "device"):
        try:
            old.device = "cpu"
        except Exception:
            pass

    t0 = time.time()
    before = _predict_labels(old, X)
    before_acc = float((before == y).sum()) / len(y)
    log.info("before retrain · feedback accuracy: %.3f "
             "(model agrees with analyst on %d / %d)",
             before_acc, int((before == y).sum()), len(y))

    # ── Fine-tune ──
    # XGBoost sklearn API supports continued training via xgb_model=.
    # We try that path first (cheapest, preserves all prior trees);
    # fall back to a plain .fit on the feedback set when the loaded
    # object doesn't support it.
    new_model = old
    try:
        from xgboost import XGBClassifier            # noqa: F401
    except ImportError:
        log.error("xgboost is not installed; cannot retrain")
        return 3

    log.info("fine-tuning %s on %d feedback rows (weight=%.1f, rounds=%d)",
             type(old).__name__, len(y), FEEDBACK_WEIGHT, args.rounds)
    # Use the low-level Booster API instead of XGBClassifier.fit —
    # cross-major-version pickles often miss attributes that
    # XGBClassifier.get_params() / fit() introspect (`device`,
    # `feature_weights`, …), which makes the sklearn path fragile.
    # xgb.train(xgb_model=booster) extends the existing tree ensemble
    # by `num_boost_round` more trees against the feedback batch,
    # then we slot the updated booster back into the XGBClassifier
    # instance so its `.predict_proba` keeps working for callers.
    import xgboost as xgb
    new_model = pickle.loads(pickle.dumps(old))
    try:
        booster = new_model.get_booster()
    except Exception as e:
        log.error("could not retrieve booster from loaded model: %s", e)
        return 4
    dmat_train = xgb.DMatrix(X, label=y, weight=w, feature_names=FEATURE_NAMES)
    params = {
        "objective":   "multi:softprob",
        "num_class":   len(LABELS),
        "tree_method": "hist",
        "max_depth":   6,
        "eta":         0.1,
        "eval_metric": "mlogloss",
        "verbosity":   0,
    }
    new_booster = xgb.train(params, dmat_train,
                            num_boost_round=int(args.rounds),
                            xgb_model=booster)
    # Plug the updated booster back into the sklearn wrapper.
    # XGBoost stores its booster on a private attribute; the public
    # `_Booster` slot has been stable across the 1.x→2.x line.
    new_model._Booster = new_booster
    new_model.n_estimators = (getattr(new_model, "n_estimators", 0) or 0) \
                              + int(args.rounds)

    after = _predict_labels(new_model, X)
    after_acc = float((after == y).sum()) / len(y)
    log.info("after retrain  · feedback accuracy: %.3f "
             "(took %.1fs)", after_acc, time.time() - t0)
    log.info("Δ accuracy: %+.3f", after_acc - before_acc)

    # ── Persist ──
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    new_path = model_path.with_name(f"{model_path.stem}.retrained.{ts}.pkl")
    if args.dry_run:
        log.info("dry-run · would have written %s", new_path)
        return 0
    _save_model(new_model, new_path, wrapper)
    log.info("wrote new model → %s", new_path)

    if args.swap:
        if after_acc > before_acc:
            backup = model_path.with_suffix(model_path.suffix + ".prev")
            shutil.copy2(model_path, backup)
            shutil.copy2(new_path, model_path)
            log.info("swapped production model. previous → %s", backup)
        else:
            log.info("--swap requested but accuracy did NOT improve "
                     "(%.3f → %.3f) — keeping the old model live",
                     before_acc, after_acc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
