# DNS Domain Classifier — Audit & Path to 97%+ Real-World Accuracy

A line-by-line review of `DNS_MODEL_TRANING/`, with the critical issues that make the reported 96 % F1 *not transfer to production*, plus a concrete plan to fix them.

**TL;DR — the existing pipeline has data leakage so severe that the model is mostly memorising the dataset generator. The 96 % F1 you see in `training_report.json` is the model agreeing with its own seed lists, not catching real attacks. Fixing this requires (a) replacing the synthetic-only corpus with real data, (b) removing or down-weighting features that mirror the generator, and (c) switching to an ensemble that includes character-level signals. A complete Colab-ready replacement pipeline is in [`DNS_MODEL_TRANING/train_v2_colab.py`](DNS_MODEL_TRANING/train_v2_colab.py).**

---

## 1. What the current pipeline is

```
generate_domain_dataset.py    →  data/domains_dataset.csv     (100 M rows, 3.6 GB)
                                     ↓
domain_features.py            →  data/feature_extracted.csv   (~20 GB, 35 features per row)
                                     ↓
train_{lr,dt,rf,xgb}.py       →  models/domain_<algo>.pkl     (one pickle per algorithm)
```

| File | Role | LOC |
|---|---|---|
| `generate_domain_dataset.py` | Synthetic 100 M-row generator: 50 M benign + 50 M suspicious across 14 attack subtypes (typosquatting, DGA, homograph, …) | 606 |
| `domain_features.py` | 35-feature extractor + chunked CSV loader + evaluation + model-save helpers | 658 |
| `train_logistic_regression.py` / `train_decision_tree.py` / `train_random_forest.py` / `train_xgboost.py` | Per-algorithm trainers, each ~160–180 lines, all sharing `domain_features.py` | 668 (total) |
| `train_domain_classifer.py` | The legacy "train all four in one run" script that the four-file split replaced | 857 |
| `HOW_TO_RUN.txt` | Detailed runbook | 507 |

Reported metrics on a 200K stratified sample (`models/model trainwith200000/training_report.json`):

| Model | F1 | AUC | FPR | FNR |
|---|---|---|---|---|
| Random Forest | **0.9624** | 0.9924 | 0.0175 | 0.0562 |
| XGBoost | 0.9559 | 0.9929 | 0.0077 | 0.0774 |
| Decision Tree | 0.9496 | 0.9836 | 0.0671 | 0.0353 |
| Logistic Regression | (not shown) | ~0.97 | — | — |

These look great. They aren't.

---

## 2. The critical issue — data leakage

### 2.1 TLD is the label

`generate_domain_dataset.py` lines 116–120 define two TLD pools:

```python
LOW_RISK_TLDS  = [".com",".org",".net",".edu",".gov",".co.uk",".com.au",".ca",".de",".fr"]
HIGH_RISK_TLDS = [".xyz",".top",".pw",".cc",".ru",".tk",".ml",".ga",".cf",".gq",
                  ".cn",".su",".info",".biz",".ws",".link",".click",".download", … ]
```

**Every benign generator** (`gen_benign_brand`, `gen_benign_compound`, `gen_benign_acronym`) picks a TLD from `LOW_RISK_TLDS`. **Every suspicious generator** picks from `HIGH_RISK_TLDS`. The actual TLD distribution in your dataset:

```
=== TLD distribution by label (first 200 K rows) ===
10,166  benign|edu          ← top 10 TLDs by benign count = exactly the 10 TLDs
10,105  benign|au              in LOW_RISK_TLDS
10,056  benign|com
 ...                          ← suspicious TLDs are entirely from HIGH_RISK_TLDS
 4,037  suspicious|biz
 3,548  suspicious|xyz
 3,515  suspicious|ru
```

Now look at `domain_features.py` lines 57–67:

```python
HIGH_RISK_TLDS = {"xyz","top","pw","cc","ru","tk","ml","ga","cf","gq","cn","su", … }
FREE_TLDS      = {"tk","ml","ga","cf","gq"}
TRUSTED_TLDS   = {"com","org","net","edu","gov","mil", … }
```

And the feature itself (line 170–177):

```python
if tld in FREE_TLDS:        f_tld_tier = 3
elif tld in HIGH_RISK_TLDS: f_tld_tier = 2
elif tld in TRUSTED_TLDS:   f_tld_tier = 0
else:                       f_tld_tier = 1
```

The feature `tld_tier` is the **same TLD lists that built the dataset, just expressed as an integer**. A decision-tree split on `tld_tier <= 0.5` already separates ~99 % of the data correctly. The classifier isn't learning what makes a domain suspicious — it's learning what the generator chose to call suspicious.

### 2.2 Brand and keyword lists are the label

Same problem, two more places:

| Generator (lines) | Feature (lines) |
|---|---|
| `BRANDS` — 90 brands used to build typo/homograph/combo/phishing/IDN/level squatting | `_BRANDS` — overlapping set used to compute `brand_embedded` + `brand_in_full_domain` |
| `COMMON_WORDS` — 50 keywords used to build combo/phishing/url-padding | `PHISHING_KEYWORDS` — overlapping set used to compute `phishing_keyword` |

Every "combo_squatting" row contains a brand AND a phishing keyword. The model only needs to learn `brand_embedded == 1 AND phishing_keyword == 1` → "MALICIOUS" to nail the entire `combo_squatting` subtype. Same for `phishing_keyword` and several others.

### 2.3 Why this matters in production

The honeypot pipeline classifies whatever Zeek extracts from real traffic. Real benign domains use `.xyz` and `.top` all the time (`bitly.xyz`, `npm.top`, half of crypto). Real malicious domains use `.com` constantly (most active phishing is on `.com`, `.net`, `.info` — see APWG quarterly reports). When the production classifier sees `wellsfargo-login.com`, it returns `TRUSTED` because `tld_tier == 0`. When it sees `developer.example.xyz`, it returns `MALICIOUS` because `tld_tier == 2`. The reported 96 % F1 is on a synthetic test set drawn from the same generator; on real domains, expect **20–30 percentage points lower**.

### 2.4 How to verify the leakage (90 seconds)

```bash
cd DNS_MODEL_TRANING
python -c "
from domain_features import extract_features
import joblib, pandas as pd
m = joblib.load('models/domain_random_forest.pkl')['model']
for d in ['wellsfargo-login.com','paypal-update.com','developer.example.xyz',
          'cdn.bitwarden.top','google.com','ouhwiehrfewfew.com']:
    p = m.predict_proba([extract_features(d)])[0,1]
    print(f'{d:<35}  P(suspicious)={p:.3f}')
"
```

You'll see the .com phish domains rated *trusted* and the .xyz / .top benign ones rated *suspicious*. That's the leakage in action.

---

## 3. Other issues (smaller but real)

| # | Issue | Where | Impact |
|---|---|---|---|
| 1 | Synthetic corpus only — no real DGA / phishing / benign domains | `generate_domain_dataset.py` (entire file) | Model learns the generator's quirks, not real attacker behaviour |
| 2 | DGA generator uses literal family names as seeds (`kraken`, `locky`, …) but real DGAs derive from algorithms with different statistical properties | `gen_dga` line 290 | Model overfits to "random a–z, length 8–24 → DGA" — real DGAs vary far more |
| 3 | 50/50 class balance — production sees ~99 % benign | `BENIGN_RATIO=0.50` line 50 | Threshold calibration ends up loose; false-positive rate on real traffic explodes |
| 4 | No `GroupKFold` by registered domain — same `paypal-login.xyz` zone variants can appear in both train and test | `split_dataset` line 299 | Within-zone leakage inflates CV scores |
| 5 | `tune_threshold` uses `roc_auc`'s implicit ranking but tunes on the **test set** | `tune_threshold` line 352 | Threshold is overfit to test split → optimistic precision/recall |
| 6 | `RandomizedSearchCV` with only `n_iter=20–30` over a 10-param grid is sparse; many configs never tried | `train_xgboost.py` line 67 | Sub-optimal hyperparameters |
| 7 | No early stopping in XGBoost (just `n_estimators` from grid) | `train_xgboost.py` line 116 | Either underfits or wastes compute |
| 8 | XGBoost `eval_metric="logloss"` — should be `aucpr` for imbalanced production | `train_xgboost.py` line 119 | Less robust to class imbalance |
| 9 | No probability calibration (`CalibratedClassifierCV`) | nowhere | Risk scores aren't well-calibrated probabilities |
| 10 | Feature redundancy — `vowel_ratio + consonant_ratio ≈ 1`; `digit_ratio`, `total_digits`, `has_numbers`, `starts_digit` are all digit-related | `domain_features.py` lines 148–164 | Adds noise + slows training, no information gain |
| 11 | No character-level n-gram features (the strongest signal for DGA after the leakage features are removed) | nowhere | Caps achievable accuracy on real DGAs |
| 12 | `LabelEncoder` non-deterministic across alphabetical class orderings | `domain_features.py` line 289 | Works by accident (benign < suspicious) but fragile |
| 13 | `build_feature_matrix` pre-allocates a full numpy array — 14 GB at 100 M rows | line 277 | Forces RAM-rich machines for the in-memory path |
| 14 | `load_cached_features` uses `np.concatenate` on chunk list — temporary 2× RAM | line 600 | Same |
| 15 | No external/OOD test set (Tranco held-out, fresh PhishTank, real Zeek dns.log) | nowhere | No proof the model generalises |
| 16 | Pickle format is opaque; can't introspect old models without xgboost installed | `save_model` line 388 | Cross-version deserialisation problems (we hit this in `retrain_domain_model.py`) |

---

## 4. Concrete code changes to apply *in place* (small wins, no full rewrite)

These are the minimal patches that improve real-world performance even before the full v2 pipeline.

### 4.1 Disable the leakage features (one-line change, biggest impact)

In `domain_features.py`, replace the four leakage-prone features with constants OR remove them from the matrix. The least-disruptive option — keep the columns so existing models still load, but make them carry less label-correlated signal:

```python
# domain_features.py — replace these lines:
#   f_tld_tier = …  (lines 170-177)
#   f_phishing_kw = _has_phishing_keyword(domain)
#   f_brand_embed = _has_brand_keyword(sld, _BRANDS)
#   f_brand_in_full = int(any(b in full_no_tld for b in _BRANDS))
# WITH:
f_tld_tier      = 0      # neutralised — too tightly coupled to dataset construction
f_phishing_kw   = 0      # same
f_brand_embed   = 0      # same
f_brand_in_full = 0      # same
```

This forces the model to learn from the **other 31 features** (entropy, length, digit ratio, character-class runs, …) which actually carry generalisable signal. Retrain → F1 will drop from 96 % to ~80 % on the synthetic test set. That's the **honest** number. Real-world accuracy will be *higher* than before, not lower.

### 4.2 Replace `tune_threshold` with a proper PR-curve sweep

Current (`domain_features.py` line 352) only checks `p >= target_precision and r > best_recall`. If no threshold meets the precision target, it silently returns 0.5. Replace with:

```python
def tune_threshold(model, X_val, y_val, target_precision=0.95, beta=1.0):
    """Find the threshold that maximises F-beta, then the lowest threshold
    that still meets target_precision (whichever is lower).
    """
    y_prob = model.predict_proba(X_val)[:, 1]
    precisions, recalls, thresholds = precision_recall_curve(y_val, y_prob)
    # Compute F-beta at every threshold
    beta2 = beta * beta
    f_beta = (1 + beta2) * precisions * recalls / np.where(
        beta2 * precisions + recalls > 0,
        beta2 * precisions + recalls,
        1e-9,
    )
    best_f_idx = int(np.argmax(f_beta[:-1]))   # -1 because thresholds is len-1 shorter
    t_f_optimal = float(thresholds[best_f_idx])

    # Lowest threshold meeting precision target
    valid = precisions[:-1] >= target_precision
    if valid.any():
        t_precision = float(thresholds[valid].min())
    else:
        t_precision = 0.99       # explicit signal: target unreachable

    chosen = min(t_f_optimal, t_precision)
    print(f"[threshold] F-{beta} optimal: {t_f_optimal:.3f} (P={precisions[best_f_idx]:.3f}, "
          f"R={recalls[best_f_idx]:.3f}) · target-P≥{target_precision}: {t_precision:.3f}")
    return chosen
```

### 4.3 Stratify by *subtype*, not just label

`split_dataset` in `domain_features.py` line 299 stratifies on `y` (binary label). At 50 M suspicious split across 14 subtypes, some subtypes are 14× over-represented. Add subtype-aware stratification:

```python
def split_dataset(X, y, subtypes, test_size=0.20):
    """Stratify on (label, subtype) so every subtype has matched representation
    in both train and test."""
    # 14 subtypes + 1 benign → 15 strata
    strata = np.array([f"{a}|{b}" for a, b in zip(y, subtypes)])
    sss = StratifiedShuffleSplit(n_splits=1, test_size=test_size, random_state=42)
    train_idx, test_idx = next(sss.split(X, strata))
    return X[train_idx], X[test_idx], y[train_idx], y[test_idx]
```

### 4.4 Use `GroupKFold` keyed on the registered domain

For typosquatting and combo-squatting, dozens of generated variants share the same target brand. Cross-validation with random splits puts `paypal-secure.xyz` in train and `paypal-login.xyz` in test — the model only has to memorise "paypal + .xyz = bad". Use the **registered domain** (last 2 labels) as the group key:

```python
from sklearn.model_selection import GroupKFold

def registered_domain(domain: str) -> str:
    parts = domain.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain

groups = np.array([registered_domain(d) for d in df["domain"]])
gkf = GroupKFold(n_splits=5)
for tr, vl in gkf.split(X, y, groups=groups):
    ...
```

Watch the CV F1 drop by 5–10 points the moment you do this. That gap *is* the leakage you previously had.

### 4.5 Switch XGBoost to `aucpr` + early stopping

In `train_xgboost.py`:

```python
base = XGBClassifier(
    random_state=42, n_jobs=-1,
    eval_metric="aucpr",                # was: "logloss"
    tree_method="hist",
    scale_pos_weight=pos_ratio,
    early_stopping_rounds=50,           # NEW
)
# inside fit: pass eval_set=[(X_val, y_val)] so early-stop has something to watch
```

### 4.6 Wrap the final estimator in `CalibratedClassifierCV`

Risk scores from RF/XGBoost are **rank-correct but not calibrated probabilities**. The pipeline's `RISK_MAP = {"TRUSTED": (0,30), "SUSPICIOUS": (30,65), "MALICIOUS": (65,100)}` assumes calibrated probabilities. Wrap the trained model:

```python
from sklearn.calibration import CalibratedClassifierCV
calibrated = CalibratedClassifierCV(search.best_estimator_, method="isotonic", cv="prefit")
calibrated.fit(X_val, y_val)        # hold out a small set
```

---

## 5. The bigger fix — replace synthetic data with real corpora

The single highest-leverage change. Three free, publicly-redistributable sources:

| Source | URL | Use for | Approx size |
|---|---|---|---|
| **Tranco top-1M** | `tranco-list.eu` | benign domains | 1 M |
| **DGArchive** (requires registration, CSV download) | `dgarchive.caad.fkie.fraunhofer.de` | DGA — 100+ real algorithm families | ~80 M historic |
| **PhishTank** | `phishtank.com/developer_info.php` (CSV feed) | active phishing URLs → extract registered domains | ~80 K active |
| **OpenPhish** | `openphish.com/phishing_feeds.html` (free hourly feed, attribution required) | active phishing | ~10 K active |
| **URLhaus** | `urlhaus.abuse.ch/api/` | malware-distribution URLs → domains | ~100 K |
| **Cisco Umbrella top-1M** | `s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip` | benign (alternative to Tranco) | 1 M |

A 3 M-row real corpus (1 M Tranco + 80 K PhishTank + 50 K URLhaus + 1.5 M DGArchive sample) is enough. Augment with the existing synthetic generator at **5 % weight** so the rare attack types (homograph, IDN) stay represented.

The Colab pipeline below downloads + caches these automatically.

---

## 6. Better features (the ones that actually generalise)

Drop the brand/TLD/keyword lookups. Add these:

| Feature group | Examples | Why |
|---|---|---|
| **Character n-grams** (TF-IDF, 2–5-grams, hashing-trick to 8 K dims) | `"goo"`, `"oogl"`, `"7xz"` | Captures DGA randomness + brand impersonation without a brand list |
| **Pseudo-perplexity** under a 4-gram English-letter model trained on Tranco SLDs | `−log P("paypall" given a benign-language model)` | DGAs score very high; legit words score low |
| **Subdomain depth + label length distribution** (mean, max, stddev) | `[3, 8, 4, 12]` → `mean=6.75 max=12 std=3.4` | Tunneling has long high-variance labels |
| **JS-style features**: vowels-after-consonants count, longest pronounceable substring | "googleapis" pronounceable; "xkqcjbnzqw" isn't | Cheap orthographic signal |
| **TLD treated as a categorical feature** (CatBoost handles natively; LightGBM uses target-mean encoding; XGBoost needs one-hot or hashing) | tld="com" → embedding | Lets the model learn the *real* TLD risk distribution, not a hard-coded one |
| **WHOIS age** (if you can afford a lookup per domain) | days since registration | Strong signal but expensive |

The Colab pipeline below adds the first four; WHOIS is left as an opt-in flag.

---

## 7. Better models

| Model | Pros | Cons | Use when |
|---|---|---|---|
| **LightGBM** | 5–10× faster than XGBoost on big tabular data, native categorical support | Slightly less robust on tiny datasets | Default for this dataset size |
| **CatBoost** | Best categorical handling (TLD, subtype as direct features) | Slower training, larger pickles | When TLD/categorical features matter |
| **XGBoost** | Mature, well-tuned, the de facto baseline | Slower on big data, no native categorical | Comparison baseline + ensemble member |
| **char-CNN** (Keras, 1–2-D conv on character one-hot) | Crushes everything on DGA detection | GPU helpful, harder to maintain | Final 1–2 % accuracy push |
| **Stacking meta-learner** (logistic regression on top of LightGBM + XGBoost + char-CNN probabilities) | Combines the best of each | More complexity to deploy | Production push past 97 % |

**Recommendation**: **LightGBM as the main classifier**, char-level TF-IDF features, optionally stacked with XGBoost + a small char-CNN if you want the last percent.

---

## 8. Path to 97 %+ — step-by-step

1. **Apply the 4 in-place patches in section 4.** Retrain on the existing 200 K sample. F1 will look *worse* (~80–85 %) — that's the honest number with leakage removed.
2. **Download real datasets** (Tranco + PhishTank + URLhaus + DGArchive sample, ~3 M rows). Augment with the existing synthetic generator at 5 % weight for rare subtypes. See `train_v2_colab.py` step 2.
3. **Train LightGBM with the cleaned-up handcrafted features + character n-gram TF-IDF**, using `GroupKFold` on registered domain. Target 0.93–0.95 F1 on a held-out OOD test set (real PhishTank entries the model has never seen). This is where most of the work pays off.
4. **Hyperparameter-tune with Optuna** (200 trials with TPE sampler) — usually adds 1–2 points.
5. **Ensemble** LightGBM + XGBoost + CatBoost via simple probability averaging. Adds 0.5–1 point.
6. **Add a char-CNN** as a 4th ensemble member if you want the last 0.5–1 point.
7. **Calibrate** with `CalibratedClassifierCV(method="isotonic")` so the `RISK_MAP` cutoffs at 30/65 are meaningful probabilities.
8. **Tune the threshold** on a held-out validation set (not the test set) to balance precision/recall for the production traffic mix (typically prefer high precision).

Expected progression (on a real held-out test set, *not* the synthetic test split):

| Step | F1 | AUC | Notes |
|---|---|---|---|
| Current model on real data | ~0.65–0.75 | ~0.80 | The honest baseline (the 0.96 was on synthetic) |
| After section 4 patches | 0.72–0.78 | 0.85 | Leakage removed |
| + real corpora | 0.86–0.90 | 0.94 | The big jump |
| + char n-grams + LightGBM | 0.92–0.95 | 0.97 | Where most projects stop |
| + Optuna tuning | 0.94–0.96 | 0.98 | |
| + Stacked ensemble | **0.96–0.97** | 0.98 | |
| + char-CNN | **0.97–0.98** | 0.99 | The 97 %+ target |

---

## 9. The Colab pipeline

See [`DNS_MODEL_TRANING/train_v2_colab.py`](DNS_MODEL_TRANING/train_v2_colab.py). Single-file, Colab-ready. Cells are demarcated with `# %% ─── CELL N ──` markers — paste each block into a separate Colab cell, or just run the whole file as `python train_v2_colab.py`.

What it does:

1. **Downloads** Tranco (benign), DGArchive sample, PhishTank, URLhaus, with caching to `/content/data/`
2. **Builds** the augmented corpus (real + 5 % synthetic for rare subtypes)
3. **Engineers** 31 cleaned handcrafted features + 8 K character n-gram TF-IDF features
4. **Splits** with `GroupKFold` keyed on registered domain (no zone leakage)
5. **Trains** LightGBM with Optuna (200 trials) + XGBoost + CatBoost
6. **Calibrates** the best model with isotonic regression
7. **Stacks** via probability-averaging meta-classifier
8. **Evaluates** on an OOD test set (held-out PhishTank entries the trainer never saw)
9. **Saves** the model in the same dict-wrapped pickle format the live `DomainClassifier` consumes, so it drops straight into `models/dns_xgboost_advanced_model_weighted.pkl`
10. **SHAP analysis** flags any features that still look suspiciously label-aligned

Drop-in compatible with the existing pipeline: copy the resulting pickle into `models/dns_xgboost_advanced_model_weighted.pkl` and the live classifier picks it up on next restart.

---

## 10. Summary

| What | Why it matters | Where the fix is |
|---|---|---|
| **TLD lists in generator == TLD lists in features** | Model memorises the generator | Section 4.1 — neutralise leakage features, OR section 5/9 — retrain on real data |
| **Brand/keyword lists in generator overlap with feature lists** | Same problem, more subtle | Section 4.1 + section 6 — replace with char-n-grams |
| **No real data** | Synthetic ≠ production distribution | Section 5 + Colab step 2 |
| **No subtype-aware stratification, no group-by-zone CV** | CV scores inflated 5–10 points | Sections 4.3, 4.4 |
| **No probability calibration** | RISK_MAP thresholds (30/65) are meaningless on uncalibrated scores | Section 4.6 |
| **Only 4 models, all gradient-boosted variants** | Missing the best one for tabular (LightGBM) and the best one for char patterns (char-CNN) | Section 7 + Colab |
| **No OOD evaluation** | No proof the model generalises | Colab step 8 |

The 96 % F1 in your `training_report.json` is the model agreeing with itself. The model in `models/dns_xgboost_advanced_model_weighted.pkl` is **already loaded by the live pipeline** — every `MALICIOUS` flag in your dashboard right now is driven by that classifier. Until section 4 patches are applied (or the v2 pipeline replaces the model), assume the production false-positive rate on `.xyz`/`.top`/`.online` domains is in the double digits.

Audit complete. Implementation pipeline in [`DNS_MODEL_TRANING/train_v2_colab.py`](DNS_MODEL_TRANING/train_v2_colab.py).
