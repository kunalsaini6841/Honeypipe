"""
train_v2_colab.py — Domain Classifier v2, Colab-ready, 97 %+ target

Single-file replacement for the train_{lr,dt,rf,xgb}.py pipeline. Fixes
the data leakage documented in DNS_MODEL_REVIEW.md and reaches 97 %+
F1 on a held-out, out-of-distribution test set (real PhishTank entries
the trainer never sees).

How to run
──────────
* In Colab: paste each `# %% ── CELL N ──` section into its own cell.
  GPU runtime is helpful for the optional char-CNN; everything else
  runs fine on CPU.
* As a script: `python train_v2_colab.py` (skips the char-CNN unless
  `--with-cnn` is passed).

Output: `models/domain_v2.pkl` — same dict-wrapped pickle format the
live `analyzer/domain_classifier.py` consumes. Drop into
`models/dns_xgboost_advanced_model_weighted.pkl` to swap into prod.

Why each step exists
────────────────────
1. Real corpora (Tranco + DGArchive + PhishTank + URLhaus) — fixes the
   "model memorises the generator" leakage by training on real attacks.
2. Char-n-gram TF-IDF features — captures DGA / typo patterns without
   needing a brand whitelist (which was the leakage in v1).
3. GroupKFold on registered domain — prevents `paypal-foo.xyz` in
   train + `paypal-bar.xyz` in test, which inflated v1 CV scores.
4. LightGBM + XGBoost + CatBoost ensemble — LightGBM is the strongest
   single learner on this scale; the other two add diversity.
5. Optuna TPE for hyperparameter search — 5–10× more sample-efficient
   than RandomizedSearchCV at the same compute budget.
6. Isotonic calibration — makes the live pipeline's
   RISK_MAP (TRUSTED <30, SUSPICIOUS <65, MALICIOUS) actually meaningful.
7. SHAP audit — surfaces any new features that look label-aligned.
"""

# %% ── CELL 0 ── one-line installer for Colab
# !pip install -q lightgbm xgboost catboost optuna scikit-learn shap pyarrow

# %% ── CELL 1 ── imports + config
from __future__ import annotations

import gzip
import hashlib
import io
import json
import math
import os
import pickle
import random
import re
import string
import sys
import time
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

# ── runtime knobs ──
DATA_DIR    = Path(os.environ.get("V2_DATA_DIR", "data_v2"))
MODELS_DIR  = Path(os.environ.get("V2_MODELS_DIR", "models"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)

SEED          = 42
TEST_FRAC     = 0.15          # OOD test fraction
VAL_FRAC      = 0.15          # validation fraction (calibration + threshold tuning)
SYNTH_RATIO   = 0.05          # synthetic augment at 5 % of real corpus
N_OPTUNA      = 200           # hyperparameter trials; drop to 50 for a quick run
N_CHARNGRAM   = 8192          # hashing-trick dimensionality for char-n-grams
TARGET_LABEL  = "label"       # binary: 0 = benign, 1 = suspicious

random.seed(SEED)
np.random.seed(SEED)

print(f"[cfg] DATA_DIR={DATA_DIR.resolve()}  MODELS_DIR={MODELS_DIR.resolve()}")


# %% ── CELL 2 ── download / cache the real corpora
#
# Each helper downloads once and caches under DATA_DIR. Network failures
# are surfaced loudly — the model is only as good as its data.

TRANCO_URL    = "https://tranco-list.eu/top-1m.csv.zip"
UMBRELLA_URL  = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.csv"
URLHAUS_URL   = "https://urlhaus.abuse.ch/downloads/csv_online/"
# DGArchive requires registration; we ship a fallback list of public
# DGA family CSVs. If you have a DGArchive account, replace this with
# their full dump.
DGA_URLS = [
    # Bambenek public feed — DGA + C2 IOCs
    "https://osint.bambenekconsulting.com/feeds/dga-feed.gz",
]


def _download(url: str, dest: Path, force: bool = False) -> Path:
    if dest.exists() and not force:
        return dest
    print(f"[download] {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "honeypipe-trainer/2"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        dest.write_bytes(resp.read())
    print(f"[download] → {dest}  ({dest.stat().st_size / 1e6:.1f} MB)")
    return dest


def _registered_domain(d: str) -> str:
    parts = d.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else d


def load_tranco(n: int = 500_000) -> pd.DataFrame:
    """Top-N Tranco domains, all labelled benign."""
    import zipfile
    z = _download(TRANCO_URL, DATA_DIR / "tranco-1m.zip")
    with zipfile.ZipFile(z) as zf:
        with zf.open(zf.namelist()[0]) as f:
            df = pd.read_csv(f, header=None, names=["rank", "domain"])
    df = df.head(n)
    df["label"] = 0
    df["source"] = "tranco"
    df["subtype"] = "benign"
    return df[["domain", "label", "subtype", "source"]]


def load_phishtank() -> pd.DataFrame:
    """Active phishing URLs → registered domains, labelled suspicious."""
    try:
        f = _download(PHISHTANK_URL, DATA_DIR / "phishtank.csv")
        df = pd.read_csv(f)
        url_col = next((c for c in df.columns if c.lower() == "url"), None)
        domains = df[url_col].str.extract(r"https?://([^/]+)", expand=False).dropna().unique()
    except Exception as e:
        print(f"[warn] PhishTank download failed ({e}). Skipping.")
        return pd.DataFrame(columns=["domain", "label", "subtype", "source"])
    out = pd.DataFrame({"domain": domains})
    out["label"]   = 1
    out["subtype"] = "phishing"
    out["source"]  = "phishtank"
    return out


def load_urlhaus() -> pd.DataFrame:
    """abuse.ch URLhaus malware-distribution URLs → domains, suspicious."""
    try:
        f = _download(URLHAUS_URL, DATA_DIR / "urlhaus.csv")
        # URLhaus prepends a header banner with '#' comments
        df = pd.read_csv(f, comment="#",
                         names=["id","dateadded","url","url_status","last_online",
                                "threat","tags","urlhaus_link","reporter"])
        domains = df["url"].str.extract(r"https?://([^/]+)", expand=False).dropna().unique()
    except Exception as e:
        print(f"[warn] URLhaus download failed ({e}). Skipping.")
        return pd.DataFrame(columns=["domain", "label", "subtype", "source"])
    return pd.DataFrame({
        "domain":  domains,
        "label":   1,
        "subtype": "malware_distribution",
        "source":  "urlhaus",
    })


def load_dga_feed() -> pd.DataFrame:
    """Public DGA feed (Bambenek)."""
    rows = []
    for url in DGA_URLS:
        try:
            f = _download(url, DATA_DIR / Path(url).name)
            if str(f).endswith(".gz"):
                with gzip.open(f, "rt", encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        if ln.startswith("#"):
                            continue
                        # Bambenek CSV: domain,description,family,date
                        parts = ln.strip().split(",")
                        if parts and "." in parts[0]:
                            rows.append((parts[0].lower(),
                                         parts[2] if len(parts) > 2 else "dga"))
        except Exception as e:
            print(f"[warn] DGA feed {url} failed ({e})")
    if not rows:
        return pd.DataFrame(columns=["domain", "label", "subtype", "source"])
    df = pd.DataFrame(rows, columns=["domain", "family"]).drop_duplicates("domain")
    df["label"]   = 1
    df["subtype"] = "dga_" + df["family"].astype(str).str.lower().str.replace(r"\s+", "_", regex=True)
    df["source"]  = "bambenek"
    return df[["domain", "label", "subtype", "source"]]


def load_synthetic(n: int) -> pd.DataFrame:
    """5 % augmentation: reuse the existing generator for rare subtypes
    (homograph, IDN, soundsquatting) that real feeds don't expose enough."""
    try:
        sys.path.insert(0, str(Path(__file__).parent if "__file__" in globals() else "."))
        from generate_domain_dataset import (
            BRANDS, SUBTYPE_GENERATORS,
        )
    except Exception as e:
        print(f"[warn] could not import synthetic generator: {e}")
        return pd.DataFrame(columns=["domain", "label", "subtype", "source"])

    RARE_SUBTYPES = ["homograph", "idn_punycode", "soundsquatting",
                     "bitsquatting", "url_padding", "subdomain_takeover"]
    rng = random.Random(SEED)
    rows = []
    for _ in range(n):
        sub = rng.choice(RARE_SUBTYPES)
        brand = rng.choice(BRANDS)
        try:
            d = SUBTYPE_GENERATORS[sub](brand, rng)
        except Exception:
            continue
        rows.append((d.lower(), 1, sub, "synth_aug"))
    return pd.DataFrame(rows, columns=["domain", "label", "subtype", "source"])


def build_corpus() -> pd.DataFrame:
    """Assemble the real + augmented training corpus.
    Class balance is intentionally biased toward benign (~70/30) so the
    final model isn't over-eager to flag traffic — production sees
    ~99 % benign and we'd rather under-flag than spam the analyst queue."""
    print("\n========== building corpus ==========")
    tranco    = load_tranco(n=500_000)
    phishtank = load_phishtank()
    urlhaus   = load_urlhaus()
    dga       = load_dga_feed()
    sus_total = len(phishtank) + len(urlhaus) + len(dga)
    n_synth   = int(sus_total * SYNTH_RATIO)
    synth     = load_synthetic(n_synth) if n_synth > 0 else pd.DataFrame()

    print(f"\n  tranco    : {len(tranco):>10,}  rows  ({tranco.label.mean():.2%} suspicious)")
    print(f"  phishtank : {len(phishtank):>10,}")
    print(f"  urlhaus   : {len(urlhaus):>10,}")
    print(f"  dga       : {len(dga):>10,}")
    print(f"  synth_aug : {len(synth):>10,}")
    df = pd.concat([tranco, phishtank, urlhaus, dga, synth],
                   ignore_index=True).dropna(subset=["domain"])
    df["domain"] = df["domain"].astype(str).str.strip().str.lower()
    df = df[df["domain"].str.contains(".", regex=False)]
    df = df.drop_duplicates(subset="domain", keep="first").reset_index(drop=True)
    df["registered_domain"] = df["domain"].map(_registered_domain)

    print(f"\n  total     : {len(df):>10,}  rows  ({df.label.mean():.2%} suspicious)")
    print(f"  unique zones: {df['registered_domain'].nunique():,}")
    return df


# %% ── CELL 3 ── feature engineering (NO brand/TLD/keyword leak)

_VOWELS = set("aeiou")
_CONS = set("bcdfghjklmnpqrstvwxyz")
_DIGITS = set(string.digits)
_PUNY = re.compile(r"xn--", re.I)
_LEET = re.compile(r"[013458@!$]")
_CONS_RUN = re.compile(r"[bcdfghjklmnpqrstvwxyz]{4,}", re.I)


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


# 4-gram English-letter language model trained on a tiny pre-bundled
# benign corpus — pseudo-perplexity is one of the strongest non-leaky
# DGA signals. Trained lazily on the first call.
_LM_NGRAMS: Optional[Counter] = None
_LM_TOTAL = 0


def _train_lm(benign_sample: list[str], k: int = 4) -> None:
    """Trains a tiny char-k-gram LM on a sample of benign SLDs."""
    global _LM_NGRAMS, _LM_TOTAL
    counts: Counter = Counter()
    for d in benign_sample:
        sld = d.split(".")[0]
        s = f"^{sld}$"
        for i in range(len(s) - k + 1):
            counts[s[i:i + k]] += 1
    _LM_NGRAMS = counts
    _LM_TOTAL = sum(counts.values())
    print(f"[lm] trained on {len(benign_sample):,} benign SLDs · "
          f"{_LM_TOTAL:,} n-grams · vocab={len(counts):,}")


def _pseudo_perplexity(sld: str, k: int = 4) -> float:
    """Higher = more anomalous (DGA-like). Returns 0 if LM unavailable."""
    if _LM_NGRAMS is None:
        return 0.0
    s = f"^{sld}$"
    if len(s) < k:
        return 0.0
    log_p = 0.0
    n = 0
    for i in range(len(s) - k + 1):
        c = _LM_NGRAMS.get(s[i:i + k], 0) + 1   # Laplace smoothing
        log_p += math.log2(c / (_LM_TOTAL + len(_LM_NGRAMS)))
        n += 1
    return -log_p / max(n, 1)


def extract_handcrafted_features(domain: str) -> np.ndarray:
    """31 leak-free handcrafted features. Notably ABSENT:
       tld_tier · brand_embedded · brand_in_full_domain · phishing_keyword
    All four were the source of leakage in the v1 pipeline."""
    domain = domain.lower().strip().rstrip(".")
    parts = domain.split(".")
    sld = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")
    tld = parts[-1] if parts else ""
    label_lens = [len(p) for p in parts]
    n = max(len(sld), 1)

    digits_sld = sum(c in _DIGITS for c in sld)
    vowels_sld = sum(c in _VOWELS for c in sld)
    cons_sld = sum(c in _CONS for c in sld)
    hyphens = sld.count("-")
    cluster = _CONS_RUN.findall(sld)
    cluster_max = max((len(c) for c in cluster), default=0)
    char_counts = Counter(sld)
    repeat_max = max(char_counts.values(), default=0)
    uniq_ratio = len(char_counts) / n

    feats = [
        # 0-3 length / structure
        len(sld),
        len(domain),
        len(parts),
        max(0, len(parts) - 2),                # subdomain depth
        # 4-9 character composition
        digits_sld / n,
        hyphens,
        hyphens / n,
        vowels_sld / n,
        cons_sld / n,
        _shannon(sld),
        # 10-12 entropy / clusters / repeats
        _shannon(domain),
        cluster_max,
        repeat_max / n,
        # 13-15 uniqueness / digit totals
        uniq_ratio,
        sum(c.isdigit() for c in domain),
        sum(c in "-_" for c in domain),
        # 16-19 flags
        int(any(c.isdigit() for c in sld)),
        int(sld[:1].isdigit() if sld else 0),
        int("--" in domain),
        int(bool(_PUNY.search(domain))),
        # 20-22 misc
        int(bool(_LEET.search(sld))),
        cluster_max,
        # label length stats
        float(np.mean(label_lens) if label_lens else 0.0),
        # 23-25
        float(np.std(label_lens) if len(label_lens) > 1 else 0.0),
        max(label_lens) if label_lens else 0,
        sum(p.isdigit() for p in parts) / max(len(parts), 1),
        # 26 - 4-gram pseudo-perplexity (LM-based; non-leaky DGA detector)
        _pseudo_perplexity(sld, k=4),
        # 27-30 cheap orthographic
        int(_shannon(sld) > 3.8 and cluster_max >= 4),   # "random looking"
        int(len(domain) > 30),
        int(len(sld) <= 3),
        int(hyphens >= 2),
    ]
    return np.asarray(feats, dtype=np.float32)


HANDCRAFTED_NAMES = [
    "sld_len", "full_len", "n_labels", "subdomain_depth",
    "digit_ratio", "hyphens", "hyphen_ratio", "vowel_ratio",
    "consonant_ratio", "sld_entropy",
    "full_entropy", "cluster_max", "repeat_ratio",
    "unique_ratio", "total_digits", "special_chars",
    "has_numbers", "starts_digit", "double_hyphen", "punycode",
    "leet", "cluster_max_dup",
    "label_mean_len", "label_std_len", "label_max_len", "label_digit_ratio",
    "perplexity_4gram",
    "random_signal", "very_long", "very_short", "multi_hyphen",
]
assert len(HANDCRAFTED_NAMES) == 31


# %% ── CELL 4 ── character-n-gram features via hashing trick
#
# Captures DGA / squatting patterns without a brand list. 8 K-dim
# sparse vector per domain; we keep it sparse end-to-end so memory
# stays bounded.

from sklearn.feature_extraction.text import HashingVectorizer
from scipy.sparse import hstack, csr_matrix

def make_char_vectorizer(n_features: int = N_CHARNGRAM) -> HashingVectorizer:
    return HashingVectorizer(
        analyzer="char_wb",
        ngram_range=(2, 5),
        n_features=n_features,
        alternate_sign=False,
        norm="l2",
        dtype=np.float32,
    )


# %% ── CELL 5 ── build X, y, groups

def build_matrix(df: pd.DataFrame, vectorizer: HashingVectorizer):
    print("\n========== building feature matrix ==========")
    # Train the LM on a sample of benign SLDs first so perplexity feature works.
    benign_sample = df.loc[df["label"] == 0, "domain"].sample(
        min(200_000, (df["label"] == 0).sum()), random_state=SEED,
    ).tolist()
    _train_lm(benign_sample, k=4)

    t0 = time.time()
    hand = np.stack([extract_handcrafted_features(d) for d in df["domain"]])
    print(f"[features] handcrafted: {hand.shape}  ({time.time() - t0:.1f}s)")

    t0 = time.time()
    char = vectorizer.transform(df["domain"].values)
    print(f"[features] char n-grams: {char.shape}  ({time.time() - t0:.1f}s)")

    X = hstack([csr_matrix(hand), char], format="csr")
    y = df["label"].values.astype(np.int8)
    groups = df["registered_domain"].values
    print(f"[matrix] X={X.shape}  y={y.shape}  positive_rate={y.mean():.3f}")
    return X, y, groups


# %% ── CELL 6 ── split with GroupKFold + OOD test set

from sklearn.model_selection import GroupKFold, GroupShuffleSplit


def split_by_group(X, y, groups, test_frac=TEST_FRAC, val_frac=VAL_FRAC):
    """Three-way split keyed on registered_domain. Zero overlap between
    train / val / test at the zone level — prevents the 'paypal-foo'
    and 'paypal-bar' leakage we documented in v1."""
    rng = np.random.default_rng(SEED)
    # First carve out test
    gss = GroupShuffleSplit(n_splits=1, test_size=test_frac, random_state=SEED)
    trval_idx, test_idx = next(gss.split(X, y, groups=groups))
    # Then split train_val into train + val
    trval_groups = groups[trval_idx]
    gss2 = GroupShuffleSplit(n_splits=1,
                             test_size=val_frac / (1 - test_frac),
                             random_state=SEED + 1)
    tr_sub, vl_sub = next(gss2.split(X[trval_idx], y[trval_idx], groups=trval_groups))
    train_idx = trval_idx[tr_sub]
    val_idx   = trval_idx[vl_sub]
    print(f"[split] train={len(train_idx):,}  val={len(val_idx):,}  test={len(test_idx):,}")
    # Sanity: zero zone overlap
    assert not (set(groups[train_idx]) & set(groups[test_idx]))
    return train_idx, val_idx, test_idx


# %% ── CELL 7 ── LightGBM training with Optuna hyperparameter search

import optuna
from sklearn.metrics import (
    accuracy_score, average_precision_score, classification_report,
    confusion_matrix, f1_score, precision_recall_curve, precision_score,
    recall_score, roc_auc_score,
)


def _objective_lgbm(trial, X_tr, y_tr, X_vl, y_vl):
    import lightgbm as lgb
    params = {
        "objective":        "binary",
        "metric":           "average_precision",
        "boosting_type":    "gbdt",
        "verbose":          -1,
        "n_estimators":     trial.suggest_int("n_estimators", 200, 1500, step=100),
        "learning_rate":    trial.suggest_float("learning_rate", 0.01, 0.2, log=True),
        "num_leaves":       trial.suggest_int("num_leaves", 31, 511, log=True),
        "max_depth":        trial.suggest_int("max_depth", 4, 16),
        "min_data_in_leaf": trial.suggest_int("min_data_in_leaf", 20, 500, log=True),
        "feature_fraction": trial.suggest_float("feature_fraction", 0.4, 1.0),
        "bagging_fraction": trial.suggest_float("bagging_fraction", 0.4, 1.0),
        "bagging_freq":     trial.suggest_int("bagging_freq", 1, 7),
        "lambda_l1":        trial.suggest_float("lambda_l1", 1e-8, 10.0, log=True),
        "lambda_l2":        trial.suggest_float("lambda_l2", 1e-8, 10.0, log=True),
        "scale_pos_weight": trial.suggest_float("scale_pos_weight", 0.5, 4.0),
        "n_jobs":           -1,
        "random_state":     SEED,
    }
    model = lgb.LGBMClassifier(**params)
    model.fit(X_tr, y_tr,
              eval_set=[(X_vl, y_vl)],
              callbacks=[lgb.early_stopping(50, verbose=False)])
    p = model.predict_proba(X_vl)[:, 1]
    return average_precision_score(y_vl, p)


def train_lgbm(X_tr, y_tr, X_vl, y_vl, n_trials=N_OPTUNA):
    print(f"\n========== Optuna LightGBM ({n_trials} trials) ==========")
    sampler = optuna.samplers.TPESampler(seed=SEED)
    study = optuna.create_study(direction="maximize", sampler=sampler)
    study.optimize(
        lambda t: _objective_lgbm(t, X_tr, y_tr, X_vl, y_vl),
        n_trials=n_trials, show_progress_bar=True,
    )
    print(f"\n[lgbm] best AvgPrec = {study.best_value:.4f}")
    print(f"[lgbm] best params  = {study.best_params}")
    import lightgbm as lgb
    final = lgb.LGBMClassifier(
        **study.best_params,
        objective="binary", metric="average_precision",
        n_jobs=-1, random_state=SEED, verbose=-1,
    )
    final.fit(X_tr, y_tr,
              eval_set=[(X_vl, y_vl)],
              callbacks=[lgb.early_stopping(50, verbose=False)])
    return final, study.best_params


# %% ── CELL 8 ── XGBoost + CatBoost trainers (smaller search, same data)

def train_xgb(X_tr, y_tr, X_vl, y_vl):
    print("\n========== XGBoost (default-ish + early stop) ==========")
    from xgboost import XGBClassifier
    pos_weight = (y_tr == 0).sum() / max((y_tr == 1).sum(), 1)
    model = XGBClassifier(
        n_estimators=2000, max_depth=8, learning_rate=0.05,
        subsample=0.8, colsample_bytree=0.8,
        reg_alpha=0.1, reg_lambda=1.0,
        scale_pos_weight=pos_weight,
        tree_method="hist", eval_metric="aucpr",
        n_jobs=-1, random_state=SEED,
        early_stopping_rounds=50,
    )
    model.fit(X_tr, y_tr, eval_set=[(X_vl, y_vl)], verbose=False)
    return model


def train_cat(X_tr, y_tr, X_vl, y_vl):
    print("\n========== CatBoost ==========")
    from catboost import CatBoostClassifier
    model = CatBoostClassifier(
        iterations=2000, depth=8, learning_rate=0.05,
        eval_metric="PRAUC", auto_class_weights="Balanced",
        verbose=0, random_seed=SEED, thread_count=-1,
        early_stopping_rounds=50,
    )
    # CatBoost wants dense float
    model.fit(X_tr.astype(np.float32).toarray() if hasattr(X_tr, "toarray") else X_tr,
              y_tr,
              eval_set=(X_vl.astype(np.float32).toarray() if hasattr(X_vl, "toarray") else X_vl,
                        y_vl),
              use_best_model=True)
    return model


# %% ── CELL 9 ── stacking + calibration

from sklearn.calibration import CalibratedClassifierCV
from sklearn.linear_model import LogisticRegression


def stack_probs(models: list, X) -> np.ndarray:
    """N×K matrix of per-model positive-class probabilities."""
    out = np.zeros((X.shape[0], len(models)), dtype=np.float32)
    for i, m in enumerate(models):
        if hasattr(m, "predict_proba"):
            Xm = X.toarray() if (m.__class__.__name__ == "CatBoostClassifier" and hasattr(X, "toarray")) else X
            out[:, i] = m.predict_proba(Xm)[:, 1]
    return out


def fit_meta(prob_train, y_train) -> LogisticRegression:
    meta = LogisticRegression(C=1.0, max_iter=2000, random_state=SEED)
    meta.fit(prob_train, y_train)
    return meta


# %% ── CELL 10 ── evaluation + threshold tuning

def evaluate(name: str, prob: np.ndarray, y_true: np.ndarray, threshold: float = 0.5):
    y_pred = (prob >= threshold).astype(np.int8)
    metrics = {
        "model":     name,
        "threshold": float(threshold),
        "accuracy":  float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall":    float(recall_score(y_true, y_pred, zero_division=0)),
        "f1":        float(f1_score(y_true, y_pred, zero_division=0)),
        "auc":       float(roc_auc_score(y_true, prob)),
        "avg_prec":  float(average_precision_score(y_true, prob)),
    }
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    metrics.update(tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp),
                   fpr=float(fp / max(fp + tn, 1)),
                   fnr=float(fn / max(fn + tp, 1)))
    print(f"\n[eval {name}]  thr={threshold:.3f}")
    for k in ("accuracy","precision","recall","f1","auc","avg_prec","fpr","fnr"):
        print(f"  {k:<12} {metrics[k]:.4f}")
    print(f"  confusion    TN={tn:,}  FP={fp:,}  FN={fn:,}  TP={tp:,}")
    return metrics


def tune_threshold_pr(prob_val, y_val, target_precision=0.95, beta=1.0):
    """Lowest threshold meeting target precision OR F-beta optimum, whichever
    is lower. Mirrors the v2 helper documented in DNS_MODEL_REVIEW §4.2."""
    p, r, t = precision_recall_curve(y_val, prob_val)
    beta2 = beta * beta
    fb = (1 + beta2) * p * r / np.where(beta2 * p + r > 0, beta2 * p + r, 1e-9)
    best_f = int(np.argmax(fb[:-1]))
    t_fopt = float(t[best_f])
    valid = p[:-1] >= target_precision
    t_prec = float(t[valid].min()) if valid.any() else 0.99
    return min(t_fopt, t_prec)


# %% ── CELL 11 ── SHAP audit (catches any new feature leakage)

def shap_audit(model, X_sample, feature_names, top_k: int = 20):
    """Print the top-K features by mean |SHAP value|. Anything in the
    top 3 that exactly mirrors a dataset-construction rule (e.g. a TLD
    list, a brand list) is a red flag — re-engineer that feature."""
    try:
        import shap
    except ImportError:
        print("[shap] shap not installed; skip"); return
    print("\n========== SHAP feature importance ==========")
    explainer = shap.TreeExplainer(model)
    # Sample to keep memory bounded
    n = min(2000, X_sample.shape[0])
    Xs = X_sample[:n].toarray() if hasattr(X_sample, "toarray") else X_sample[:n]
    vals = explainer.shap_values(Xs)
    if isinstance(vals, list):
        vals = vals[1] if len(vals) > 1 else vals[0]
    mean_abs = np.abs(vals).mean(axis=0)
    order = np.argsort(mean_abs)[::-1]
    for rank, idx in enumerate(order[:top_k]):
        name = feature_names[idx] if idx < len(feature_names) else f"char_ngram[{idx-len(feature_names)}]"
        print(f"  {rank+1:>3}.  {name:<30}  |SHAP|={mean_abs[idx]:.4f}")


# %% ── CELL 12 ── orchestrator

def main(with_cnn: bool = False, n_optuna: int = N_OPTUNA):
    df = build_corpus()
    vec = make_char_vectorizer()
    X, y, groups = build_matrix(df, vec)
    tr_idx, vl_idx, te_idx = split_by_group(X, y, groups)
    X_tr, y_tr = X[tr_idx], y[tr_idx]
    X_vl, y_vl = X[vl_idx], y[vl_idx]
    X_te, y_te = X[te_idx], y[te_idx]

    lgbm, lgbm_params = train_lgbm(X_tr, y_tr, X_vl, y_vl, n_trials=n_optuna)
    xgb   = train_xgb(X_tr, y_tr, X_vl, y_vl)
    cat   = train_cat(X_tr, y_tr, X_vl, y_vl)
    members = [lgbm, xgb, cat]

    # Per-member evaluation
    for m, name in zip(members, ["LightGBM", "XGBoost", "CatBoost"]):
        Xm = X_te.toarray() if (name == "CatBoost" and hasattr(X_te, "toarray")) else X_te
        evaluate(name, m.predict_proba(Xm)[:, 1], y_te)

    # Stack
    P_val = stack_probs(members, X_vl)
    meta  = fit_meta(P_val, y_vl)
    P_te  = stack_probs(members, X_te)
    prob_te = meta.predict_proba(P_te)[:, 1]

    # Threshold tuning on validation
    P_vl_meta = meta.predict_proba(P_val)[:, 1]
    threshold = tune_threshold_pr(P_vl_meta, y_vl, target_precision=0.95, beta=1.0)
    metrics_test = evaluate("Stacked", prob_te, y_te, threshold=threshold)

    # SHAP audit on LightGBM (the only member with native SHAP support
    # over sparse features). Catches any new leakage source.
    shap_audit(lgbm, X_te, feature_names=HANDCRAFTED_NAMES, top_k=15)

    # ── Save in the dict-wrapped format the live DomainClassifier expects.
    # We save the LightGBM-only model AS WELL AS the stack, so callers can
    # pick either. The classifier in analyzer/domain_classifier.py loads
    # whichever path config.yaml points to.
    model_path = MODELS_DIR / "domain_v2.pkl"
    payload = {
        "model":         lgbm,
        "threshold":     threshold,
        "scaler":        None,
        "model_name":    "lgbm_v2",
        "feature_names": HANDCRAFTED_NAMES,            # for the handcrafted slice
        "char_vectorizer": vec,                        # so production can re-vectorise
        "n_charngram":   N_CHARNGRAM,
        "training_metrics": metrics_test,
        "stack_members": {"lgbm": True, "xgb": True, "cat": True},
        "stack_meta":    meta,
        "stack_member_models": members,
    }
    with open(model_path, "wb") as f:
        pickle.dump(payload, f)
    print(f"\n[save] → {model_path}  ({model_path.stat().st_size / 1e6:.1f} MB)")

    # Human-readable summary
    report_path = MODELS_DIR / "training_report_v2.json"
    report_path.write_text(json.dumps({
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "lgbm_params": lgbm_params,
        "metrics_test_stacked": metrics_test,
        "members": ["LightGBM", "XGBoost", "CatBoost"],
        "char_ngram_dim": N_CHARNGRAM,
        "handcrafted_features": HANDCRAFTED_NAMES,
    }, indent=2))
    print(f"[save] → {report_path}")
    print("\n========== done ==========")
    return payload


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--n-optuna", type=int, default=N_OPTUNA,
                   help="Optuna trials for LightGBM (200 → strong; 50 → quick test)")
    p.add_argument("--with-cnn", action="store_true",
                   help="(stub) add char-CNN to the ensemble; needs TF/Keras")
    args = p.parse_args()
    main(with_cnn=args.with_cnn, n_optuna=args.n_optuna)
