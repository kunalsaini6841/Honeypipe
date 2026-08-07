#!/usr/bin/env python3
"""
train_domain_model.py
─────────────────────
Train the RandomForest domain classifier and save it to models/domain_rf.pkl

Usage
─────
  # Quick train on built-in synthetic data
  python train_domain_model.py

  # Train on real domain lists (recommended)
  python train_domain_model.py \
      --benign  data/top-1m.csv \
      --malicious data/dga_domains.txt \
      --phishing  data/phishing_domains.txt

Built-in synthetic data
───────────────────────
  If no external lists are provided the script generates ~20 000 synthetic
  samples (benign / DGA-like / phishing-like) so the heuristic model can be
  bootstrapped immediately.  Replace with real lists for production quality.

Real dataset sources (free)
───────────────────────────
  Benign  : Tranco top-1M  https://tranco-list.eu/
  DGA     : DGArchive      https://dgarchive.caad.fkie.fraunhofer.de/
  Phishing: PhishTank CSV  https://www.phishtank.com/developer_info.php
            OpenPhish      https://openphish.com/phishing_feeds.html
"""

import argparse
import pickle
import random
import string
import sys
from pathlib import Path

import numpy as np

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))
from analyzer.domain_classifier import extract_features, FEATURE_NAMES, LABELS

try:
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.model_selection import train_test_split, cross_val_score
    from sklearn.metrics import classification_report, confusion_matrix
    from sklearn.preprocessing import label_binarize
    _SKLEARN_OK = True
except ImportError:
    _SKLEARN_OK = False
    print("ERROR: scikit-learn not installed.  Run:  pip install scikit-learn")
    sys.exit(1)


# ─── Synthetic domain generators ─────────────────────────────────────────────

_BENIGN_TLDS  = ["com", "net", "org", "co.uk", "edu", "gov"]
_ABUSED_TLDS  = ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "club", "online"]
_REAL_BENIGN  = [
    "google", "youtube", "facebook", "amazon", "twitter", "instagram",
    "linkedin", "microsoft", "apple", "netflix", "reddit", "wikipedia",
    "github", "stackoverflow", "cloudflare", "akamai", "fastly",
    "dropbox", "slack", "zoom", "stripe", "twilio", "sendgrid",
]


def _rand_str(n: int, chars=string.ascii_lowercase) -> str:
    return "".join(random.choices(chars, k=n))


def _dga_domain() -> str:
    """Simulate DGA domain: random consonant-heavy string + abused TLD."""
    length = random.randint(10, 22)
    chars  = string.ascii_lowercase
    # DGA domains have low vowel ratio and high entropy
    label  = _rand_str(length, chars)
    tld    = random.choice(_ABUSED_TLDS)
    return f"{label}.{tld}"


def _phishing_domain() -> str:
    """Simulate phishing: brand name + hyphen + noise + common TLD."""
    brand = random.choice(["paypal", "amazon", "google", "microsoft",
                            "apple", "netflix", "bankofamerica", "chase"])
    noise = _rand_str(random.randint(4, 10))
    tld   = random.choice(["com", "net", "xyz", "online"])
    pattern = random.choice([
        f"{brand}-{noise}.{tld}",
        f"{noise}-{brand}.{tld}",
        f"{brand}{noise}.{tld}",
        f"secure-{brand}.{tld}",
        f"{brand}-login.{tld}",
        f"{brand}-support.{tld}",
        f"account-{brand}.{tld}",
    ])
    return pattern


def _benign_domain() -> str:
    """Simulate benign: real name or short readable word + trusted TLD."""
    base = random.choice([
        random.choice(_REAL_BENIGN),
        _rand_str(random.randint(4, 10), string.ascii_lowercase),
        "".join(random.choices(string.ascii_lowercase, k=random.randint(3, 8)))
         + str(random.randint(1, 99)),
    ])
    sub = random.choice(["", "www.", "mail.", "api.", "cdn.", "static."])
    tld = random.choice(_BENIGN_TLDS)
    return f"{sub}{base}.{tld}"


def generate_synthetic(n_per_class: int = 8000):
    domains, labels = [], []
    for _ in range(n_per_class):
        domains.append(_benign_domain());   labels.append(0)   # TRUSTED
    for _ in range(n_per_class):
        domains.append(_phishing_domain()); labels.append(1)   # SUSPICIOUS
    for _ in range(n_per_class):
        domains.append(_dga_domain());      labels.append(2)   # MALICIOUS
    return domains, labels


# ─── Real-list loaders ────────────────────────────────────────────────────────

def load_benign(path: str, limit: int = 50000) -> list[str]:
    domains = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Tranco: "rank,domain"  or plain domain list
            parts = line.split(",")
            domain = parts[-1].strip()
            if domain:
                domains.append(domain)
            if len(domains) >= limit:
                break
    return domains


def load_malicious(path: str, limit: int = 30000) -> list[str]:
    domains = []
    with open(path) as f:
        for line in f:
            domain = line.strip().lower()
            if domain and not domain.startswith("#"):
                domains.append(domain)
            if len(domains) >= limit:
                break
    return domains


# ─── Training ─────────────────────────────────────────────────────────────────

def train(domains: list[str], labels: list[int], model_path: Path):
    print(f"\n  Domains   : {len(domains):,}")
    print(f"  Labels    : {dict(zip(*np.unique(labels, return_counts=True)))}")
    print("  Extracting features …")

    X = np.array([extract_features(d) for d in domains], dtype=np.float32)
    y = np.array(labels, dtype=np.int32)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("  Training RandomForest …")
    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    clf.fit(X_train, y_train)

    # ── Evaluation ──
    y_pred = clf.predict(X_test)
    print("\n" + "─" * 60)
    print("  CLASSIFICATION REPORT")
    print("─" * 60)
    print(classification_report(y_test, y_pred, target_names=LABELS))

    print("  CONFUSION MATRIX")
    print("─" * 60)
    cm = confusion_matrix(y_test, y_pred)
    for row, name in zip(cm, LABELS):
        print(f"  {name:12}: {row}")

    cv_scores = cross_val_score(clf, X, y, cv=5, scoring="f1_macro", n_jobs=-1)
    print(f"\n  5-fold CV F1-macro: {cv_scores.mean():.3f} ± {cv_scores.std():.3f}")

    # ── Feature importance ──
    print("\n  FEATURE IMPORTANCE")
    print("─" * 60)
    for name, imp in sorted(
        zip(FEATURE_NAMES, clf.feature_importances_),
        key=lambda x: x[1], reverse=True
    ):
        bar = "█" * int(imp * 50)
        print(f"  {name:30} {imp:.3f}  {bar}")

    # ── Save (dict-wrapped so loader can verify feature contract) ──
    model_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "model":         clf,
        "labels":        LABELS,
        "feature_names": FEATURE_NAMES,
        "version":       2,
    }
    with open(model_path, "wb") as f:
        pickle.dump(payload, f)
    print(f"\n  ✓ Model saved → {model_path}")


# ─── CLI ──────────────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(description="Train HoneyPipe domain classifier")
    p.add_argument("--benign",    help="Benign domain list (Tranco CSV or plain)")
    p.add_argument("--malicious", help="Malicious/DGA domain list (plain, one per line)")
    p.add_argument("--phishing",  help="Phishing domain list (plain, one per line)")
    p.add_argument("--model-path", default="models/domain_rf.pkl")
    p.add_argument("--synthetic-only", action="store_true",
                   help="Force synthetic data even if lists are provided")
    return p.parse_args()


def main():
    args = parse_args()
    model_path = Path(args.model_path)

    print("=" * 60)
    print("  HoneyPipe — Domain Classifier Training")
    print("=" * 60)

    domains: list[str] = []
    labels:  list[int] = []

    if not args.synthetic_only and (args.benign or args.malicious or args.phishing):
        if args.benign:
            print(f"  Loading benign domains from {args.benign} …")
            b = load_benign(args.benign)
            domains.extend(b); labels.extend([0] * len(b))
            print(f"    Loaded {len(b):,} benign")

        if args.malicious:
            print(f"  Loading malicious/DGA from {args.malicious} …")
            m = load_malicious(args.malicious)
            domains.extend(m); labels.extend([2] * len(m))
            print(f"    Loaded {len(m):,} malicious")

        if args.phishing:
            print(f"  Loading phishing from {args.phishing} …")
            ph = load_malicious(args.phishing)
            domains.extend(ph); labels.extend([1] * len(ph))
            print(f"    Loaded {len(ph):,} phishing/suspicious")

    if not domains:
        print("  No external lists provided → generating synthetic dataset")
        domains, labels = generate_synthetic(n_per_class=8000)

    train(domains, labels, model_path)


if __name__ == "__main__":
    main()
