"""
train_v3.py — Domain Classifier v3.

Fixes the two v2 problems uncovered in production:
  * v2 calls `www.google.com`, `update.googleapis.com`, Akamai CDN
    subdomains MALICIOUS because they're not in Tranco top-500K.
  * v2 misses `bsnl.login.com.ml`-style brand-squatting because
    that pattern is sparse in PhishTank.

v3 changes vs v2:
  1. Add Cisco Umbrella top-200K (different ranking than Tranco — captures
     CDN-style subdomain traffic).
  2. Generate 80K synthetic benign CDN-style subdomains
     (cdn7.googleapis.com, edge12.azureedge.net, …) so the model sees
     "subdomain.bigbrand.tld" as benign.
  3. Generate 60K synthetic brand-squat phish on free TLDs
     (paypal.login.com.ml, bsnl.verify.tk, …) so the BSNL pattern
     appears in training.
  4. Use trial-4 best LGBM params from v2 (no Optuna search — keeps
     wall-clock to ~20 min instead of 8+ hours).
  5. Skip CatBoost (OOM-killed v2 on the 30GB box).
  6. Wrap the final LightGBM in CalibratedClassifierCV(isotonic) so
     the probabilities mean what they say (P=0.95 ≈ 95% precision).
  7. Save as DNS_MODEL_TRANING/models/domain_v3.pkl with
     model_version=v3 so the live classifier can recognise it.

Drop-in compatible with the v2 pickle format the live
analyzer/domain_classifier.py already handles.
"""
from __future__ import annotations

import argparse
import gzip
import logging
import pickle
import random
import string
import sys
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix, hstack
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, average_precision_score, confusion_matrix,
    f1_score, precision_recall_curve, precision_score, recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

# Reuse the v2 helpers we already validated
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from train_v2_colab import (              # noqa: E402
    HANDCRAFTED_NAMES, N_CHARNGRAM, SEED, _train_lm,
    extract_handcrafted_features, load_tranco, load_phishtank,
    load_urlhaus, _registered_domain,
)

# ── data + output dirs ──
DATA_DIR   = HERE / "data_v3"
MODELS_DIR = HERE / "models"
DATA_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)

UMBRELLA_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"


# ──────────────────────────────────────────────────────────────────
#  NEW CORPUS — Cisco Umbrella + synthetic CDN + synthetic squat
# ──────────────────────────────────────────────────────────────────

def _download(url: str, dest: Path) -> Path:
    if dest.exists():
        return dest
    print(f"[download] {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "honeypipe-v3/1"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        dest.write_bytes(resp.read())
    print(f"[download] → {dest}  ({dest.stat().st_size / 1e6:.1f} MB)")
    return dest


def load_umbrella(n: int = 200_000) -> pd.DataFrame:
    """Cisco Umbrella top domains — DNS-traffic-ranked benign.
    Different from Tranco (web-ranked) so it captures CDN/subdomain
    patterns Tranco's top-500K misses."""
    try:
        z = _download(UMBRELLA_URL, DATA_DIR / "umbrella-1m.csv.zip")
        with zipfile.ZipFile(z) as zf:
            with zf.open(zf.namelist()[0]) as f:
                df = pd.read_csv(f, header=None, names=["rank", "domain"]).head(n)
    except Exception as e:
        print(f"[warn] Cisco Umbrella download failed ({e}). Skipping.")
        return pd.DataFrame(columns=["domain","label","subtype","source"])
    df["label"]   = 0
    df["subtype"] = "umbrella"
    df["source"]  = "umbrella"
    return df[["domain","label","subtype","source"]]


def gen_cdn_subdomains(n: int = 80_000) -> pd.DataFrame:
    """Generate realistic benign CDN/infrastructure subdomain patterns
    so the model stops calling `cdn123.googleapis.com` malicious.
    These mirror the kind of subdomain naming real services use
    (random-looking IDs, region prefixes, version tags)."""
    BIG_BRAND_DOMAINS = [
        # Google
        "google.com", "googleapis.com", "gvt1.com", "gstatic.com",
        "googleusercontent.com", "youtube.com",
        # Microsoft
        "microsoft.com", "msftncsi.com", "windows.com", "office.com",
        "live.com", "windowsupdate.com", "msedge.net",
        # Azure
        "azureedge.net", "azure.com", "trafficmanager.net",
        "azurewebsites.net", "blob.core.windows.net", "table.core.windows.net",
        # CDNs
        "akamai.net", "akamaiedge.net", "akamaized.net", "edgesuite.net",
        "edgekey.net", "cloudfront.net", "fastly.net",
        # Cloudflare
        "cloudflare.com", "cloudflareinsights.com", "workers.dev",
        # AWS
        "amazonaws.com", "s3.amazonaws.com", "elb.amazonaws.com",
        "execute-api.amazonaws.com", "cloudfront.amazonaws.com",
        # Other infrastructure
        "facebook.com", "fbcdn.net", "twimg.com", "githubusercontent.com",
        "atlassian.net", "salesforce.com", "force.com",
        "synology.net", "synology.com", "mysynology.net",
        "apple.com", "icloud.com", "mzstatic.com",
        "asertdnsresearch.com",  # Arbor DNS scanner; benign infra
    ]
    PREFIX_TEMPLATES = [
        # Region/role prefixes — what real CDNs name their edges
        lambda r: f"edge{r.randint(1,9999)}",
        lambda r: f"cdn{r.randint(1,9999)}",
        lambda r: f"e{r.randint(1000,99999)}",
        lambda r: f"a{r.randint(100,9999)}",
        lambda r: f"v{r.randint(1,99)}.{r.choice(['cdn','edge','static','assets'])}{r.randint(1,99)}",
        lambda r: f"{r.choice(['us','eu','ap','sa','af','me'])}-{r.choice(['east','west','north','south','central'])}-{r.randint(1,9)}",
        lambda r: f"client{r.randint(1,99)}",
        lambda r: f"server{r.randint(1,99)}",
        lambda r: f"node{r.randint(1,999)}",
        lambda r: f"app{r.choice(['','-','_'])}{r.randint(1,99)}",
        # Random ID-looking labels like Akamai's e13678.dscb.akamaiedge.net
        lambda r: ''.join(r.choices(string.ascii_lowercase + string.digits,
                                    k=r.randint(6, 14))),
        # Multi-level: a.b.c.brand.tld
        lambda r: f"{r.choice(['static','cdn','api','assets','media'])}-"
                  + ''.join(r.choices(string.ascii_lowercase, k=4))
                  + f".{r.choice(['us','eu','ap'])}",
        # "Internal-looking" service mesh
        lambda r: f"{r.choice(['mail','smtp','imap','pop','api','www','ftp','vpn'])}"
                  + f"{r.randint(1,99) if r.random() < 0.4 else ''}",
        # Single random subdomain
        lambda r: ''.join(r.choices(string.ascii_lowercase, k=r.randint(3, 8))),
        # Long random — match Akamai's e13678.dscb.akamaiedge.net pattern
        lambda r: ''.join(r.choices(string.ascii_lowercase + string.digits, k=r.randint(8, 16)))
                  + f".{''.join(r.choices(string.ascii_lowercase, k=4))}",
    ]
    rng = random.Random(SEED + 1)
    rows = []
    for _ in range(n):
        brand = rng.choice(BIG_BRAND_DOMAINS)
        prefix = rng.choice(PREFIX_TEMPLATES)(rng)
        domain = f"{prefix}.{brand}"
        rows.append((domain.lower(), 0, "benign_cdn", "synth_cdn"))
    return pd.DataFrame(rows, columns=["domain","label","subtype","source"])


def gen_brand_squat_phish(n: int = 60_000) -> pd.DataFrame:
    """Generate brand-impersonation phishing on free TLDs — the pattern
    the BSNL case in production showed v2 was missing.

    Output examples:
        bsnl.login.com.ml
        paypal.verify.com.tk
        sbi.update.online
        chase-secure-login.cf
        microsoft.account.support.ga
    """
    BRANDS_TO_IMPERSONATE = [
        # Indian + global banks (most common phish targets in your traffic)
        "bsnl", "sbi", "icici", "hdfc", "axis", "kotak", "pnb", "bob",
        "yes", "indianbank", "iob", "uco", "canara", "central",
        # Global brands
        "paypal", "amazon", "microsoft", "google", "apple", "facebook",
        "instagram", "twitter", "linkedin", "netflix", "spotify",
        "chase", "wellsfargo", "citibank", "hsbc", "barclays",
        "santander", "bankofamerica", "americanexpress", "visa",
        "mastercard", "wise", "revolut", "coinbase", "binance",
        # Telecom & utilities
        "airtel", "jio", "vodafone", "att", "verizon", "tmobile",
        "comcast", "xfinity", "spectrum",
        # SaaS
        "gmail", "outlook", "office365", "dropbox", "github", "atlassian",
        "salesforce", "shopify", "stripe",
    ]
    PHISH_KEYWORDS = [
        "login", "signin", "verify", "verification", "secure", "security",
        "update", "confirm", "account", "auth", "support", "help",
        "alert", "warning", "notice", "password", "reset", "unlock",
        "recover", "billing", "payment", "invoice", "wallet",
    ]
    FREE_AND_ABUSED_TLDS = [
        "ml", "tk", "ga", "cf", "gq",      # Freenom free tier
        "xyz", "top", "icu", "buzz", "club", "online", "site",
        "live", "info", "biz", "co", "cc", "pw",
    ]
    PATTERNS = [
        # bsnl.login.com.ml — direct brand + keyword + multi-level TLD
        lambda b,k,t,r: f"{b}.{k}.com.{t}",
        # paypal.verify.tk — brand + keyword + free TLD
        lambda b,k,t,r: f"{b}.{k}.{t}",
        # secure-bsnl-login.tk
        lambda b,k,t,r: f"{r.choice(['secure','www','my','official'])}-{b}-{k}.{t}",
        # bsnl-secure-login.ml
        lambda b,k,t,r: f"{b}-{r.choice(['secure','official','support'])}-{k}.{t}",
        # login.bsnl-support.ml
        lambda b,k,t,r: f"{k}.{b}-{r.choice(['support','help','service'])}.{t}",
        # www.bsnl.login.tk
        lambda b,k,t,r: f"www.{b}.{k}.{t}",
        # bsnl.account-update.ml (looks like brand owns it)
        lambda b,k,t,r: f"{b}.{r.choice(['account','customer','user'])}-{k}.{t}",
        # account.bsnl-india.ml — geo decoy
        lambda b,k,t,r: f"{k}.{b}-{r.choice(['india','official','team','net'])}.{t}",
        # bsnl-login-page-secure-2024.ml — long FUD chain
        lambda b,k,t,r: f"{b}-{k}-page-{r.choice(['secure','official','update'])}.{t}",
        # bsnl-net-login.ml — wrong-TLD style
        lambda b,k,t,r: f"{b}-{r.choice(['net','com','co','in'])}-{k}.{t}",
    ]
    rng = random.Random(SEED + 2)
    rows = []
    for _ in range(n):
        b   = rng.choice(BRANDS_TO_IMPERSONATE)
        k   = rng.choice(PHISH_KEYWORDS)
        t   = rng.choice(FREE_AND_ABUSED_TLDS)
        pat = rng.choice(PATTERNS)
        try:
            domain = pat(b, k, t, rng)
        except Exception:
            continue
        rows.append((domain.lower(), 1, "brand_squat", "synth_squat"))
    return pd.DataFrame(rows, columns=["domain","label","subtype","source"])


def build_corpus_v3() -> pd.DataFrame:
    """Combine real corpora + the two new synthetic generators."""
    print("\n========== building v3 corpus ==========")
    tranco    = load_tranco(n=500_000)
    umbrella  = load_umbrella(n=200_000)
    phishtank = load_phishtank()
    urlhaus   = load_urlhaus()
    cdn_synth = gen_cdn_subdomains(n=80_000)
    squat     = gen_brand_squat_phish(n=60_000)

    parts = [tranco, umbrella, phishtank, urlhaus, cdn_synth, squat]
    for name, d in zip(["tranco","umbrella","phishtank","urlhaus","cdn_synth","squat"], parts):
        print(f"  {name:<12} {len(d):>10,} rows")

    df = pd.concat(parts, ignore_index=True).dropna(subset=["domain"])
    df["domain"] = df["domain"].astype(str).str.strip().str.lower()
    df = df[df["domain"].str.contains(".", regex=False)]
    # Deduplicate; for collisions, keep the suspicious label (safety bias).
    df = df.sort_values("label", ascending=False).drop_duplicates(subset="domain", keep="first")
    df["registered_domain"] = df["domain"].map(_registered_domain)
    print(f"\n  total      {len(df):>10,} rows  ({df.label.mean():.2%} suspicious)")
    print(f"  unique zones {df['registered_domain'].nunique():>10,}")
    return df.reset_index(drop=True)


# ──────────────────────────────────────────────────────────────────
#  TRAINING
# ──────────────────────────────────────────────────────────────────

LGBM_BEST_PARAMS = {
    # Same as v2 finalize_v2.py — Optuna trial 4 winner from yesterday.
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


def build_matrix(df: pd.DataFrame, vec: HashingVectorizer):
    print("\n========== building feature matrix ==========")
    benign_sample = df.loc[df["label"] == 0, "domain"].sample(
        min(200_000, (df["label"] == 0).sum()), random_state=SEED,
    ).tolist()
    _train_lm(benign_sample, k=4)
    t0 = time.time()
    hand = np.stack([extract_handcrafted_features(d) for d in df["domain"]])
    print(f"[features] handcrafted: {hand.shape}  ({time.time() - t0:.1f}s)")
    t0 = time.time()
    char = vec.transform(df["domain"].values)
    print(f"[features] char n-grams: {char.shape}  ({time.time() - t0:.1f}s)")
    X = hstack([csr_matrix(hand), char], format="csr")
    y = df["label"].values.astype(np.int8)
    groups = df["registered_domain"].values
    print(f"[matrix] X={X.shape}  y={y.shape}  positive_rate={y.mean():.3f}")
    return X, y, groups


def split_by_group(X, y, groups, test_frac=0.15, val_frac=0.15):
    gss = GroupShuffleSplit(n_splits=1, test_size=test_frac, random_state=SEED)
    trval_idx, test_idx = next(gss.split(X, y, groups=groups))
    trval_g = groups[trval_idx]
    gss2 = GroupShuffleSplit(n_splits=1,
                             test_size=val_frac / (1 - test_frac),
                             random_state=SEED + 1)
    tr_sub, vl_sub = next(gss2.split(X[trval_idx], y[trval_idx], groups=trval_g))
    train_idx = trval_idx[tr_sub]
    val_idx   = trval_idx[vl_sub]
    print(f"[split] train={len(train_idx):,}  val={len(val_idx):,}  test={len(test_idx):,}")
    return train_idx, val_idx, test_idx


def train_lgbm(X_tr, y_tr, X_vl, y_vl):
    print("\n========== LightGBM (v2 trial-4 params + bigger corpus) ==========")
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


def train_xgb(X_tr, y_tr, X_vl, y_vl):
    print("\n========== XGBoost ==========")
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


def evaluate(name, prob, y_true, threshold=0.5):
    y_pred = (prob >= threshold).astype(np.int8)
    metrics = {
        "model": name, "threshold": float(threshold),
        "accuracy":  float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall":    float(recall_score(y_true, y_pred, zero_division=0)),
        "f1":        float(f1_score(y_true, y_pred, zero_division=0)),
        "auc":       float(roc_auc_score(y_true, prob)),
        "avg_prec":  float(average_precision_score(y_true, prob)),
    }
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    metrics.update(tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp),
                   fpr=float(fp / max(fp+tn,1)), fnr=float(fn / max(fn+tp,1)))
    print(f"\n[eval {name}]  thr={threshold:.3f}")
    for k in ("precision","recall","f1","auc","avg_prec","fpr","fnr"):
        print(f"  {k:<10} {metrics[k]:.4f}")
    print(f"  conf       TN={tn:,}  FP={fp:,}  FN={fn:,}  TP={tp:,}")
    return metrics


def tune_threshold(prob_val, y_val, target_precision=0.95):
    p, r, t = precision_recall_curve(y_val, prob_val)
    fb = 2 * p * r / np.where(p + r > 0, p + r, 1e-9)
    best_f = int(np.argmax(fb[:-1]))
    t_fopt = float(t[best_f])
    valid = p[:-1] >= target_precision
    t_prec = float(t[valid].min()) if valid.any() else 0.99
    return min(t_fopt, t_prec)


def main():
    logging.basicConfig(level=logging.WARNING)
    print(f"v3 training starting · {time.strftime('%H:%M:%S')}")

    df = build_corpus_v3()
    vec = HashingVectorizer(
        analyzer="char_wb", ngram_range=(2, 5),
        n_features=N_CHARNGRAM, alternate_sign=False, norm="l2", dtype=np.float32,
    )
    X, y, groups = build_matrix(df, vec)
    tr_idx, vl_idx, te_idx = split_by_group(X, y, groups)
    X_tr, y_tr = X[tr_idx], y[tr_idx]
    X_vl, y_vl = X[vl_idx], y[vl_idx]
    X_te, y_te = X[te_idx], y[te_idx]

    lgbm = train_lgbm(X_tr, y_tr, X_vl, y_vl)
    xgb_ = train_xgb(X_tr, y_tr, X_vl, y_vl)

    # Per-member eval
    p_lg_te = lgbm.predict_proba(X_te)[:, 1]
    p_xg_te = xgb_.predict_proba(X_te)[:, 1]
    evaluate("LightGBM (uncalibrated)", p_lg_te, y_te)
    evaluate("XGBoost (uncalibrated)",  p_xg_te, y_te)

    # ── Isotonic calibration on the LGBM (the real fix v3 adds) ──
    # CalibratedClassifierCV with cv="prefit" expects an already-trained
    # estimator and a held-out set. The val set is what we use.
    print("\n========== isotonic calibration on LightGBM ==========")
    calibrated_lgbm = CalibratedClassifierCV(lgbm, method="isotonic", cv="prefit")
    calibrated_lgbm.fit(X_vl, y_vl)
    p_cal_te = calibrated_lgbm.predict_proba(X_te)[:, 1]
    evaluate("LightGBM (CALIBRATED)", p_cal_te, y_te)

    # ── Stack LGBM + XGB via logistic meta on val ──
    P_val = np.column_stack([
        calibrated_lgbm.predict_proba(X_vl)[:, 1],
        xgb_.predict_proba(X_vl)[:, 1],
    ])
    meta = LogisticRegression(C=1.0, max_iter=2000, random_state=SEED).fit(P_val, y_vl)
    P_te = np.column_stack([p_cal_te, p_xg_te])
    p_stack = meta.predict_proba(P_te)[:, 1]

    # Tune threshold on val
    P_val_meta = meta.predict_proba(P_val)[:, 1]
    thr = tune_threshold(P_val_meta, y_vl, target_precision=0.95)
    metrics_stack = evaluate(f"Stacked (CALIBRATED LGBM + XGB)", p_stack, y_te, threshold=thr)

    # Pick the winner: usually calibrated LGBM alone unless stack
    # materially beats it.
    metrics_lgbm_cal = evaluate("LightGBM (CALIBRATED, thr-tuned)", p_cal_te, y_te,
                                threshold=tune_threshold(calibrated_lgbm.predict_proba(X_vl)[:,1], y_vl))

    if metrics_stack["f1"] > metrics_lgbm_cal["f1"] + 0.005:
        winner = "stack"
        final_payload = {
            "model":          calibrated_lgbm,        # for direct .predict_proba
            "stack_meta":     meta,
            "xgb_member":     xgb_,
            "use_stack":      True,
            "threshold":      thr,
        }
        print(f"\n[winner] stacked ensemble (F1={metrics_stack['f1']:.4f})")
    else:
        winner = "lgbm_calibrated"
        final_payload = {
            "model":     calibrated_lgbm,
            "use_stack": False,
            "threshold": tune_threshold(calibrated_lgbm.predict_proba(X_vl)[:,1], y_vl),
        }
        print(f"\n[winner] calibrated LightGBM alone (F1={metrics_lgbm_cal['f1']:.4f})")

    final_payload.update({
        "scaler":           None,
        "model_name":       f"v3_{winner}",
        "model_version":    "v3",       # ← v3 marker for the live classifier
        "feature_names":    HANDCRAFTED_NAMES,
        "char_vectorizer":  vec,
        "n_charngram":      N_CHARNGRAM,
        "training_metrics": metrics_stack if winner == "stack" else metrics_lgbm_cal,
        "lgbm_best_params": LGBM_BEST_PARAMS,
        "trained_at":       time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "notes": "v3: + Cisco Umbrella + synthetic CDN benign + synthetic brand-squat "
                 "phish + isotonic calibration. Designed to fix v2's two failure modes "
                 "(infrastructure FPs, brand-squat FNs).",
    })

    out_path = MODELS_DIR / "domain_v3.pkl"
    with open(out_path, "wb") as f:
        pickle.dump(final_payload, f)
    print(f"\n[save] → {out_path}  ({out_path.stat().st_size/1e6:.1f} MB)")
    return final_payload


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.parse_args()
    main()
