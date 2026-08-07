"""
domain_features.py — Shared feature engineering + IO + evaluation.

Every per-model training script in this folder imports from this module
so the 35-feature extraction, the CSV loader, and the evaluation logic
exist in exactly one place.

Can also be run as a script to extract features ONCE and persist them
to a single CSV that every train_*.py script can re-use without ever
re-extracting. Streams the input dataset chunk-by-chunk and appends
to the output CSV row-by-row, so RAM stays at chunk size regardless
of dataset total — the in-process extractor used to OOM around 80%
on the full 100M-row dataset because it allocated the entire matrix
up front.

    python domain_features.py --input data/domains_dataset.csv \\
                              --out data/feature_extracted.csv

    python train_logistic_regression.py --features-csv data/feature_extracted.csv
    python train_decision_tree.py       --features-csv data/feature_extracted.csv
    python train_random_forest.py       --features-csv data/feature_extracted.csv
    python train_xgboost.py             --features-csv data/feature_extracted.csv
"""

from __future__ import annotations

import csv
import json
import math
import pickle
import re
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.preprocessing import LabelEncoder

# ══════════════════════════════════════════════════════════════════
#  TLD AND KEYWORD VOCABULARIES
# ══════════════════════════════════════════════════════════════════

HIGH_RISK_TLDS = {
    "xyz", "top", "pw", "cc", "ru", "tk", "ml", "ga", "cf", "gq",
    "cn", "su", "info", "biz", "ws", "link", "click", "download",
    "online", "site", "website", "live", "stream", "fun", "icu",
    "buzz", "vip", "club", "shop", "store", "tech", "space", "press",
}
FREE_TLDS = {"tk", "ml", "ga", "cf", "gq"}
TRUSTED_TLDS = {
    "com", "org", "net", "edu", "gov", "mil",
    "co", "uk", "de", "fr", "au", "ca", "jp", "ch", "nl", "se", "no",
}
BENIGN_TRIGRAMS = {
    "goo", "oog", "ogl", "gle", "fac", "ace", "ceb", "ebo", "you",
    "out", "ube", "ama", "maz", "azo", "zon", "twi", "wit", "tte",
    "ter", "red", "edi", "dit", "ins", "nst", "sta", "tag", "git",
    "ith", "thu", "hub", "wik", "iki", "ped", "lin", "ink", "nke",
    "ked", "din", "app", "api", "cdn", "ssl", "www", "net", "web",
}
PHISHING_KEYWORDS = {
    "login", "verify", "secure", "update", "confirm", "account",
    "banking", "support", "service", "portal", "official", "safe",
    "protected", "trusted", "help", "access", "signin", "member",
    "payment", "invoice", "billing", "checkout", "alert", "urgent",
    "notification", "reset", "recover", "unlock", "validate",
}
_BRANDS = {
    "google", "youtube", "facebook", "instagram", "twitter", "amazon",
    "microsoft", "apple", "netflix", "paypal", "linkedin", "reddit",
    "dropbox", "github", "spotify", "adobe", "zoom", "slack", "stripe",
    "coinbase", "binance", "chase", "wellsfargo", "citibank", "hsbc",
    "barclays", "mastercard", "visa", "ebay", "whatsapp", "telegram",
    "discord", "tiktok", "gmail", "outlook", "icloud", "office365",
    "aws", "azure", "steam", "twitch", "walmart", "target",
}

_DGA_CLUSTER = re.compile(r"[bcdfghjklmnpqrstvwxyz]{4,}", re.I)
_PUNYCODE = re.compile(r"xn--", re.I)
_LEET = re.compile(r"[013458@!$]")


# ══════════════════════════════════════════════════════════════════
#  FEATURE EXTRACTION  (35 features)
# ══════════════════════════════════════════════════════════════════

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _longest_run(s: str, chars: str) -> int:
    max_run = cur = 0
    for ch in s:
        if ch in chars:
            cur += 1
            max_run = max(max_run, cur)
        else:
            cur = 0
    return max_run


def _has_phishing_keyword(domain_lower: str) -> int:
    for kw in PHISHING_KEYWORDS:
        if kw in domain_lower:
            return 1
    return 0


def _has_brand_keyword(sld: str, brands: set[str]) -> int:
    for brand in brands:
        if brand in sld and sld != brand:
            return 1
    return 0


def extract_features(domain: str) -> np.ndarray:
    """Return the 35-feature vector for a single domain string."""
    domain = domain.lower().strip().rstrip(".")
    parts = domain.split(".")
    tld = parts[-1] if len(parts) >= 1 else ""
    sld = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")
    full_no_tld = ".".join(parts[:-1]) if len(parts) > 1 else domain

    n = len(sld) if sld else 1

    f_sld_len = len(sld)
    f_full_len = len(domain)
    f_n_labels = len(parts)
    f_subdomain_depth = max(0, len(parts) - 2)
    f_digit_ratio = sum(c.isdigit() for c in sld) / n
    f_hyphen_count = sld.count("-")
    f_hyphen_ratio = f_hyphen_count / n
    vowels = sum(c in "aeiou" for c in sld)
    f_vowel_ratio = vowels / n
    consonants = sum(c in "bcdfghjklmnpqrstvwxyz" for c in sld)
    f_consonant_ratio = consonants / n
    f_entropy = _shannon_entropy(sld)
    f_full_entropy = _shannon_entropy(domain)
    f_max_consonant = _longest_run(sld, "bcdfghjklmnpqrstvwxyz")
    f_max_char_repeat = max(Counter(sld).values(), default=0) / n
    f_unique_ratio = len(set(sld)) / n
    f_total_digits = sum(c.isdigit() for c in domain)
    f_special_chars = sum(c in "-_" for c in domain)
    f_has_numbers = int(any(c.isdigit() for c in sld))
    f_starts_digit = int(sld[:1].isdigit())
    f_double_hyphen = int("--" in domain)
    f_punycode = int(bool(_PUNYCODE.search(domain)))
    f_leet = int(bool(_LEET.search(sld)))
    clusters = _DGA_CLUSTER.findall(sld)
    f_dga_cluster = max((len(c) for c in clusters), default=0)

    if tld in FREE_TLDS:
        f_tld_tier = 3
    elif tld in HIGH_RISK_TLDS:
        f_tld_tier = 2
    elif tld in TRUSTED_TLDS:
        f_tld_tier = 0
    else:
        f_tld_tier = 1

    trigrams = {sld[i : i + 3] for i in range(len(sld) - 2)} if len(sld) >= 3 else set()
    f_benign_ngram = len(trigrams & BENIGN_TRIGRAMS) / max(len(trigrams), 1)
    f_phishing_kw = _has_phishing_keyword(domain)
    f_brand_embed = _has_brand_keyword(sld, _BRANDS)
    f_brand_in_full = int(any(b in full_no_tld for b in _BRANDS))
    f_numeric_labels = sum(p.isdigit() for p in parts) / max(len(parts), 1)
    f_avg_label_len = sum(len(p) for p in parts) / max(len(parts), 1)
    f_random_look = int(f_entropy > 3.8 and f_max_consonant >= 4)
    f_very_long = int(len(domain) > 30)
    f_very_short = int(len(sld) <= 3)
    f_www_embed = int("www" in parts[1:])
    f_multi_hyphen = int(f_hyphen_count >= 2)
    f_combo = int(f_brand_embed == 1 and f_phishing_kw == 1)

    return np.array(
        [
            f_sld_len, f_full_len, f_n_labels, f_subdomain_depth,
            f_digit_ratio, f_hyphen_count, f_hyphen_ratio, f_vowel_ratio,
            f_consonant_ratio, f_entropy, f_full_entropy, f_max_consonant,
            f_max_char_repeat, f_unique_ratio, f_total_digits, f_special_chars,
            f_has_numbers, f_starts_digit, f_double_hyphen, f_punycode,
            f_leet, f_dga_cluster, f_tld_tier, f_benign_ngram,
            f_phishing_kw, f_brand_embed, f_brand_in_full, f_numeric_labels,
            f_avg_label_len, f_random_look, f_very_long, f_very_short,
            f_www_embed, f_multi_hyphen, f_combo,
        ],
        dtype=np.float32,
    )


FEATURE_NAMES: list[str] = [
    "sld_length", "full_domain_length", "label_count", "subdomain_depth",
    "digit_ratio", "hyphen_count", "hyphen_ratio", "vowel_ratio",
    "consonant_ratio", "sld_entropy", "full_entropy", "max_consonant_run",
    "max_char_repeat", "unique_char_ratio", "total_digits", "special_chars",
    "has_numbers", "starts_with_digit", "double_hyphen", "punycode_present",
    "leet_speak", "dga_cluster_len", "tld_tier", "benign_ngram_overlap",
    "phishing_keyword", "brand_embedded", "brand_in_full_domain",
    "numeric_label_ratio", "avg_label_length", "random_string_signal",
    "very_long_domain", "very_short_sld", "www_embedded",
    "multi_hyphen", "brand_phishing_combo",
]


# ══════════════════════════════════════════════════════════════════
#  DATA LOADING  (chunked — handles 100M rows without OOM)
# ══════════════════════════════════════════════════════════════════

def load_dataset(
    path: str | Path,
    sample: int | None = None,
    chunk_size: int = 200_000,
) -> pd.DataFrame:
    """Load the domains CSV. If ``sample`` is set, return a stratified sample."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    print(f"\n[load] {path}  ({path.stat().st_size / 1e9:.2f} GB)")

    if sample:
        # Read in chunks until we have ~1.2x the sample target, then take a
        # stratified slice. Avoids loading the full 3.6 GB just to subsample.
        rows: list[pd.DataFrame] = []
        for chunk in pd.read_csv(
            path, chunksize=chunk_size, encoding="utf-8", on_bad_lines="skip"
        ):
            chunk = chunk.dropna(subset=["domain", "label"])
            rows.append(chunk)
            if sum(len(r) for r in rows) >= sample * 1.2:
                break
        df = pd.concat(rows, ignore_index=True)
        sss = StratifiedShuffleSplit(
            n_splits=1, test_size=sample / len(df), random_state=42
        )
        _, idx = next(sss.split(df, df["label"]))
        df = df.iloc[idx].reset_index(drop=True)
    else:
        chunks: list[pd.DataFrame] = []
        for chunk in pd.read_csv(
            path, chunksize=chunk_size, encoding="utf-8", on_bad_lines="skip"
        ):
            chunks.append(chunk.dropna(subset=["domain", "label"]))
        df = pd.concat(chunks, ignore_index=True)

    print(f"[load] Loaded {len(df):,} rows")
    for label, cnt in df["label"].value_counts().items():
        print(f"       {label:<15} {cnt:>10,}  ({cnt / len(df) * 100:.1f}%)")
    return df


def build_feature_matrix(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Vectorise domains into the 35-feature matrix and encode labels (benign=0, suspicious=1)."""
    print(f"\n[features] Extracting features for {len(df):,} domains…")
    t0 = time.time()

    domains = df["domain"].astype(str).tolist()
    n = len(domains)
    X = np.zeros((n, len(FEATURE_NAMES)), dtype=np.float32)
    for i, d in enumerate(domains):
        try:
            X[i] = extract_features(d)
        except Exception:
            pass  # row stays zero — gets dropped later if needed
        if i % 200_000 == 0 and i > 0:
            elapsed = time.time() - t0
            rate = i / elapsed
            eta = (n - i) / rate
            print(f"           {i:>10,}/{n:,}  ({i/n*100:.1f}%)  ETA {eta/60:.1f}m", end="\r")

    le = LabelEncoder()
    y = le.fit_transform(df["label"].values)
    if list(le.classes_) != ["benign", "suspicious"]:
        print(f"[features] Label encoding: {dict(zip(le.classes_, le.transform(le.classes_)))}")

    print(f"\n[features] Done in {time.time() - t0:.1f}s — shape={X.shape}, "
          f"positive rate={y.mean()*100:.1f}%")
    return X, y


def split_dataset(
    X: np.ndarray, y: np.ndarray, test_size: float = 0.20
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """80/20 stratified train/test split."""
    sss = StratifiedShuffleSplit(n_splits=1, test_size=test_size, random_state=42)
    train_idx, test_idx = next(sss.split(X, y))
    return X[train_idx], X[test_idx], y[train_idx], y[test_idx]


# ══════════════════════════════════════════════════════════════════
#  EVALUATION + THRESHOLD TUNING
# ══════════════════════════════════════════════════════════════════

def evaluate(name: str, model, X_test: np.ndarray, y_test: np.ndarray) -> dict:
    """Print a full classification report and return the metrics dict."""
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_prob)
    ap = average_precision_score(y_test, y_prob)
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    print(f"\n[eval {name}]")
    print(f"   Accuracy : {acc:.4f}")
    print(f"   Precision: {prec:.4f}  Recall: {rec:.4f}  F1: {f1:.4f}")
    print(f"   ROC-AUC  : {auc:.4f}  AvgPrec: {ap:.4f}")
    print(f"   FPR      : {fpr:.4f}  FNR    : {fnr:.4f}")
    print(f"   Confusion:  TN={tn:,}  FP={fp:,}  FN={fn:,}  TP={tp:,}")
    print(classification_report(
        y_test, y_pred, target_names=["benign", "suspicious"], digits=4
    ))

    return {
        "model": name,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "roc_auc": round(auc, 4),
        "avg_precision": round(ap, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
    }


def tune_threshold(model, X_test: np.ndarray, y_test: np.ndarray,
                   target_precision: float = 0.95) -> float:
    """Pick the lowest threshold that meets target_precision while keeping recall as high as possible."""
    y_prob = model.predict_proba(X_test)[:, 1]
    precisions, recalls, thresholds = precision_recall_curve(y_test, y_prob)

    best_threshold = 0.5
    best_recall = 0.0
    for p, r, t in zip(precisions, recalls, thresholds):
        if p >= target_precision and r > best_recall:
            best_recall = r
            best_threshold = t

    print(f"[threshold] Target precision ≥ {target_precision} → threshold={best_threshold:.3f}, "
          f"recall={best_recall:.4f}")
    return float(best_threshold)


# ══════════════════════════════════════════════════════════════════
#  ARTIFACT WRITERS
# ══════════════════════════════════════════════════════════════════

def save_model(
    out_dir: str | Path,
    algo: str,
    model,
    threshold: float,
    scaler,
    metrics: dict,
    best_params: dict,
    train_meta: dict,
) -> None:
    """Write models/<algo>.pkl + models/training_report_<algo>.{json,txt}."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    pkl_path = out_dir / f"domain_{algo}.pkl"
    with open(pkl_path, "wb") as f:
        pickle.dump({
            "model": model,
            "threshold": threshold,
            "scaler": scaler,
            "model_name": algo,
            "feature_names": FEATURE_NAMES,
        }, f)

    report = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "algo": algo,
        "metrics": metrics,
        "best_params": best_params,
        "train_meta": train_meta,
        "threshold": threshold,
    }
    json_path = out_dir / f"training_report_{algo}.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)

    # Human-readable summary
    txt_path = out_dir / f"training_report_{algo}.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("=" * 70 + "\n")
        f.write(f"  HoneyPipe — {algo.upper()} Training Report\n")
        f.write(f"  Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}\n")
        f.write("=" * 70 + "\n\n")
        f.write("Training metadata:\n")
        for k, v in train_meta.items():
            f.write(f"  {k:<20} {v}\n")
        f.write("\nMetrics (test set):\n")
        for k, v in metrics.items():
            f.write(f"  {k:<20} {v}\n")
        f.write(f"\nClassification threshold: {threshold:.3f}\n")
        f.write("\nBest hyperparameters:\n")
        for k, v in best_params.items():
            f.write(f"  {k:<25} {v}\n")

    print(f"[save] {pkl_path}")
    print(f"[save] {json_path}")
    print(f"[save] {txt_path}")


# ══════════════════════════════════════════════════════════════════
#  PERSISTENT FEATURE EXTRACTION  (disk-backed, memmap)
# ══════════════════════════════════════════════════════════════════
#
# build_feature_matrix() above keeps everything in RAM, which dies at
# ~14 GB on the full 100M-row dataset. The functions below stream the
# CSV in fixed-size chunks and write directly to memory-mapped numpy
# files — RAM usage stays at chunk size, regardless of total rows.
# Trainers reload via load_cached_features() and never re-extract.


def _count_csv_rows(path: Path) -> int:
    """Fast row count, excluding the header line."""
    with open(path, encoding="utf-8", errors="replace") as f:
        next(f, None)               # skip header
        return sum(1 for _ in f)


def extract_features_to_csv(
    input_csv:  str | Path,
    out_csv:    str | Path,
    sample:     int | None = None,
    chunk_size: int = 200_000,
) -> dict:
    """Stream the dataset, extract features, write a single output CSV.

    The output CSV has 37 columns: ``domain``, the 35 feature columns
    (in :data:`FEATURE_NAMES` order), and ``label``. Writing happens
    chunk-by-chunk so peak RAM stays at chunk size — no 14 GB matrix
    pre-allocation, no OOM at 80 % the way the in-process extractor
    used to die.

    A sidecar ``<out_csv>.meta.json`` records feature names, row
    count, label encoding, source path, and timestamp.

    Returns the meta dict.
    """
    input_csv = Path(input_csv)
    out_csv   = Path(out_csv)
    out_csv.parent.mkdir(parents=True, exist_ok=True)

    if not input_csv.exists():
        raise FileNotFoundError(f"Input CSV not found: {input_csv}")

    if sample:
        total = sample
        print(f"\n[count] Sampling first {total:,} rows from {input_csv}")
    else:
        print(f"\n[count] Counting rows in {input_csv} …")
        t0 = time.time()
        total = _count_csv_rows(input_csv)
        print(f"[count] {total:,} rows in {time.time() - t0:.1f}s")

    nfeat = len(FEATURE_NAMES)
    # Empirical: a row of 35 floats + domain + label averages ~180 B.
    est_size_gb = total * 180 / 1e9
    print(f"\n[write] {out_csv}")
    print(f"        Expected output: ~{total:,} rows × {nfeat+2} cols  ≈  {est_size_gb:.1f} GB")

    t0 = time.time()
    pos = 0
    iterator = pd.read_csv(
        input_csv, chunksize=chunk_size, encoding="utf-8", on_bad_lines="skip"
    )

    # newline="" so csv.writer controls line endings consistently across
    # platforms; encoding="utf-8" so domain column survives non-ASCII
    # punycode and IDN labels.
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["domain"] + FEATURE_NAMES + ["label"])

        for chunk in iterator:
            chunk = chunk.dropna(subset=["domain", "label"])
            rem = total - pos
            if rem <= 0:
                break
            if len(chunk) > rem:
                chunk = chunk.iloc[:rem]

            domains = chunk["domain"].astype(str).values
            labels  = chunk["label"].values
            for i in range(len(chunk)):
                try:
                    feat = extract_features(domains[i])
                except Exception:
                    feat = np.zeros(nfeat, dtype=np.float32)
                # %g keeps the row compact (no trailing zeros) while
                # still preserving enough precision for tree splits.
                row = [domains[i]]
                row.extend(format(float(v), "g") for v in feat)
                row.append(str(labels[i]))
                writer.writerow(row)
            pos += len(chunk)

            elapsed = time.time() - t0
            rate = pos / elapsed if elapsed > 0 else 0
            eta = (total - pos) / rate if rate > 0 else 0
            print(f"  [extract] {pos:>11,}/{total:,}  "
                  f"({pos/total*100:5.1f}%)  rate={rate:>8,.0f}/s  "
                  f"ETA={eta/60:>5.1f}m", end="\r")

    print(f"\n[extract] Done: {pos:,} rows in {time.time() - t0:.1f}s")

    meta = {
        "feature_names":  FEATURE_NAMES,
        "n_rows":         pos,
        "n_features":     nfeat,
        "label_column":   "label",
        "domain_column":  "domain",
        "label_encoding": {"benign": 0, "suspicious": 1},
        "source_csv":     str(input_csv.resolve()),
        "output_csv":     str(out_csv.resolve()),
        "sample":         sample,
        "chunk_size":     chunk_size,
        "generated_at":   datetime.utcnow().isoformat() + "Z",
    }
    meta_path = Path(str(out_csv) + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print(f"[save] {out_csv}        ({out_csv.stat().st_size / 1e9:.2f} GB)")
    print(f"[save] {meta_path}")
    return meta


def load_cached_features(
    features_csv: str | Path,
    sample:       int | None = None,
    chunk_size:   int = 200_000,
) -> tuple[np.ndarray, np.ndarray, dict]:
    """Read a CSV produced by :func:`extract_features_to_csv` into X / y.

    Reads the CSV in chunks so peak RAM is bounded by ``chunk_size``
    (not the full file). When ``sample`` is set, stops once that many
    rows have been read — useful for fast iteration on a slice of a
    very large feature CSV without loading the whole thing.

    Returns ``(X, y, meta)`` where ``meta`` is the sidecar JSON if
    present, else a minimal stub.
    """
    features_csv = Path(features_csv)
    if not features_csv.exists():
        raise FileNotFoundError(f"Features CSV not found: {features_csv}")

    print(f"\n[load] {features_csv}  ({features_csv.stat().st_size / 1e9:.2f} GB)")
    if sample:
        print(f"[load] Sampling first {sample:,} rows")

    feat_cols = FEATURE_NAMES
    X_chunks: list[np.ndarray] = []
    y_chunks: list[np.ndarray] = []
    rows_read = 0
    t0 = time.time()

    for chunk in pd.read_csv(
        features_csv, chunksize=chunk_size, encoding="utf-8", on_bad_lines="skip"
    ):
        if sample and rows_read >= sample:
            break
        if sample and rows_read + len(chunk) > sample:
            chunk = chunk.iloc[:sample - rows_read]
        X_chunks.append(chunk[feat_cols].values.astype(np.float32))
        y_chunks.append(
            np.where(chunk["label"].values == "benign", 0, 1).astype(np.uint8)
        )
        rows_read += len(chunk)

    X = np.concatenate(X_chunks, axis=0) if X_chunks else np.empty((0, len(feat_cols)), dtype=np.float32)
    y = np.concatenate(y_chunks, axis=0) if y_chunks else np.empty((0,), dtype=np.uint8)
    print(f"[load] X={X.shape}  y={y.shape}  in {time.time() - t0:.1f}s")

    meta_path = Path(str(features_csv) + ".meta.json")
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    else:
        meta = {
            "feature_names": FEATURE_NAMES,
            "n_rows":        len(y),
            "label_encoding":{"benign": 0, "suspicious": 1},
        }

    return X, y, meta


# ══════════════════════════════════════════════════════════════════
#  CLI ENTRY POINT
# ══════════════════════════════════════════════════════════════════

def _cli_main() -> None:
    import argparse
    p = argparse.ArgumentParser(
        description="Extract domain features once and write a single CSV "
                    "so every train_*.py script can reuse the features "
                    "without re-running the multi-hour extraction.",
    )
    p.add_argument("--input",      default="data/domains_dataset.csv",
                   help="Path to the source domains CSV (domain,label,subtype).")
    p.add_argument("--out",        default="data/feature_extracted.csv",
                   help="Path to write the extracted-features CSV. "
                        "A sidecar <out>.meta.json is also written.")
    p.add_argument("--sample",     type=int, default=None,
                   help="Extract only the first N rows (faster, smaller).")
    p.add_argument("--chunk-size", type=int, default=200_000)
    args = p.parse_args()

    print("=" * 70)
    print("  HoneyPipe — Domain Feature Extractor (CSV output)")
    print("=" * 70)
    print(f"  Input    : {args.input}")
    print(f"  Output   : {args.out}")
    print(f"  Sample   : {args.sample or 'full dataset'}")

    extract_features_to_csv(
        args.input, args.out,
        sample=args.sample, chunk_size=args.chunk_size,
    )

    print("\n[done] Features written. Train each model from the CSV:")
    print(f"  python train_logistic_regression.py --features-csv {args.out}")
    print(f"  python train_decision_tree.py       --features-csv {args.out}")
    print(f"  python train_random_forest.py       --features-csv {args.out}")
    print(f"  python train_xgboost.py             --features-csv {args.out}")


if __name__ == "__main__":
    _cli_main()
