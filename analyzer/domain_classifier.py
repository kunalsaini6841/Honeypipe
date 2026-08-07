"""
domain_classifier.py
────────────────────
Classifies extracted domains as TRUSTED / SUSPICIOUS / MALICIOUS
using an XGBoost classifier trained on 16 lexical features.

No external API calls — fully offline.

Feature contract
────────────────
All 16 features (see :data:`FEATURE_NAMES`) are produced by
:func:`extract_features`. Any model persisted under
``models/dns_xgboost_advanced_model_weighted.pkl`` MUST use the same
feature vector in the same order, or inference is refused.

Class mapping
─────────────
The trained model emits class indices [0, 1, 2] which map to
[TRUSTED, SUSPICIOUS, MALICIOUS] in that order.

Supported pickle payloads
─────────────────────────
1. Raw XGBClassifier / sklearn estimator (legacy + new model).
2. ``{"model": <estimator>, "labels": [...], "feature_names": [...]}``
   — preferred. Extra keys such as ``threshold`` or ``scaler`` are tolerated.

Optional resources
──────────────────
* ``ml.top1m_list`` (config) — newline-delimited domain list. When
  present, the ``is_top1m`` feature is set to 1 for SLDs in the list.
* No external file is needed for ``has_suspicious_word``; a built-in
  list of common phishing / malware tokens is used.
"""

from __future__ import annotations

import logging
import math
import pickle
import re
from collections import Counter
from pathlib import Path
from typing import Any, Optional

import numpy as np

# joblib is the canonical loader for sklearn / XGBoost pickles — it
# handles the binary segments that XGBoost stuffs into the payload.
# We still fall back to plain pickle for legacy dict-wrapped models.
try:
    import joblib  # type: ignore
except Exception:  # pragma: no cover
    joblib = None  # noqa: N816

# ─── TLD reputation tiers ─────────────────────────────────────────────────────
_TLD_TIER: dict[str, int] = {
    "com": 0, "net": 0, "org": 0, "edu": 0, "gov": 0, "mil": 0,
    "uk": 0, "de": 0, "fr": 0, "jp": 0, "au": 0, "ca": 0,
    "io": 1, "co": 1, "me": 1, "info": 1, "biz": 1,
    "xyz": 2, "top": 2, "club": 2, "online": 2, "site": 2,
    "click": 2, "live": 2, "store": 2, "tech": 2, "cc": 2,
    "tk": 3, "ml": 3, "ga": 3, "cf": 3, "gq": 3,
}

_DGA_CONSONANT_CLUSTERS = re.compile(r"[bcdfghjklmnpqrstvwxyz]{4,}", re.I)

# Compiled once. Matches a label that is *only* digits + dots (an IPv4-shaped
# domain) — corresponds to the model's `has_ip_pattern` feature.
_IP_PATTERN_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Built-in list of tokens commonly found in phishing / malware domain
# labels. Lower-case, substring-matched against the joined domain (no
# word boundary — `paypal-login.tld` matches both `paypal` and `login`).
_SUSPICIOUS_WORDS: set[str] = {
    "login", "signin", "secure", "verify", "verification",
    "account", "wallet", "support", "admin", "update",
    "paypal", "bank", "banking", "amazon", "apple", "microsoft",
    "google", "facebook", "instagram", "office365",
    "free", "gift", "prize", "bonus", "reward",
    "urgent", "alert", "confirm", "recovery", "reset",
}

_WHITELIST = {
    "google.com", "googleapis.com", "gstatic.com", "youtube.com",
    "facebook.com", "instagram.com", "twitter.com", "x.com",
    "amazon.com", "amazonaws.com", "microsoft.com", "azure.com",
    "apple.com", "icloud.com", "cloudflare.com", "akamai.com",
    "fastly.com", "github.com", "githubusercontent.com",
    "wikipedia.org", "mozilla.org", "firefox.com",
    "telegram.org", "telegram.me", "api.telegram.org",
    "checkip.dyndns.org", "ip-api.com", "icanhazip.com",
    "reallyfreegeoip.org",
}


# ─── Brand-impersonation hard rule ────────────────────────────────────────────
# Catches credential-harvest patterns the ML model misses, e.g.
#   bsnl.login.com.ml  → impersonates BSNL on Mali's free TLD
#   paypal-verify.tk   → impersonates PayPal
#
# Logic: if any protected brand appears in the domain string AND the
# TLD is one of the abused / free-registration TLDs, treat it as
# MALICIOUS regardless of what the ML score says. The rule fires
# AFTER the whitelist check (so google.com isn't caught by itself)
# and BEFORE the ML path (so its verdict overrides the model).

# Indian banks / telecom / utilities (highest-priority impersonation targets
# for the user's honeypot deployment) + global brands phishers reuse.
_PROTECTED_BRANDS = {
    # Indian banks & telecom (the BSNL case)
    "bsnl", "sbi", "icici", "hdfc", "axisbank", "kotak", "pnb",
    "indianbank", "iob", "uco", "canarabank", "bankofbaroda",
    "airtel", "jio", "vodafone", "vi", "idea",
    # Global banks
    "paypal", "chase", "wellsfargo", "citibank", "hsbc", "barclays",
    "santander", "bankofamerica", "americanexpress", "amex",
    "visa", "mastercard", "wise", "revolut",
    # Crypto exchanges
    "coinbase", "binance", "kraken", "blockchain",
    # Big tech (only flag when on a free TLD — popular impersonation)
    "google", "microsoft", "apple", "amazon", "facebook", "instagram",
    "twitter", "linkedin", "netflix", "spotify", "github",
    "gmail", "outlook", "office365", "icloud", "dropbox",
    # Telecoms / SaaS
    "att", "verizon", "comcast", "tmobile", "xfinity",
    "salesforce", "shopify", "stripe",
}

# Free or commonly-abused TLDs where brand-impersonation is a phishing
# signal. .ml/.tk/.ga/.cf/.gq are the Freenom freebies; the rest are
# cheap-registration TLDs over-represented in phishing data.
_ABUSED_TLDS = {
    "ml", "tk", "ga", "cf", "gq",                # Freenom free
    "xyz", "top", "icu", "buzz", "club",         # cheap registration
    "online", "site", "website", "live",
    "pw", "cc", "su",                            # known phish-heavy
}


def _check_brand_impersonation(domain: str) -> Optional[dict]:
    """Return ``{"brand": <name>, "tld": <tld>}`` when the domain looks
    like brand-impersonation on an abused TLD; else ``None``.

    Whitelist short-circuits at the caller level — google.com itself
    won't reach here. What reaches here is e.g.
    ``bsnl.login.com.ml`` → brand="bsnl", tld="ml" → flagged.

    We require BOTH conditions:
      1. abused TLD     (else .com domains with brand subdomains would
                          fire on benign things like client.google.com)
      2. brand in zone  (substring match, intentionally loose; a few FP
                          on e.g. "googlefonts.com.ml" is acceptable to
                          catch the long tail of impersonation patterns)
    """
    d = (domain or "").lower().strip(".")
    if not d or "." not in d:
        return None
    parts = d.split(".")
    tld = parts[-1]
    if tld not in _ABUSED_TLDS:
        return None
    # Look for any protected brand as a label or substring
    for brand in _PROTECTED_BRANDS:
        # Exact label match anywhere in the path
        if brand in parts:
            return {"brand": brand, "tld": tld}
        # Substring inside any label (e.g. "secure-paypal-login")
        for p in parts[:-1]:        # skip the TLD itself
            if brand in p:
                return {"brand": brand, "tld": tld}
    return None


# ─── Feature extraction ───────────────────────────────────────────────────────

def _shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _longest_consonant_run(label: str) -> int:
    m = _DGA_CONSONANT_CLUSTERS.findall(label)
    return max((len(x) for x in m), default=0)


def _longest_digit_run(label: str) -> int:
    longest = cur = 0
    for ch in label:
        if ch.isdigit():
            cur += 1
            longest = max(longest, cur)
        else:
            cur = 0
    return longest


# Top-1M lookup is populated by DomainClassifier._load_top1m at startup.
# Module-level so the (stateless) :func:`extract_features` can read it
# without needing a classifier instance.
_TOP1M: set[str] = set()

# Process-wide cache of loaded models, keyed by absolute model path.
# Two reasons this exists:
#
#  1. multiprocessing.Pool forks workers AFTER the parent has loaded
#     the model. The workers inherit the loaded object in CoW memory.
#     Re-running joblib.load inside each worker means all N workers
#     read the same XGBoost pickle simultaneously, which deadlocks on
#     xgboost's native deserialization locks. Caching here lets the
#     workers see the already-loaded model and skip the second load.
#
#  2. Some tests construct multiple DomainClassifier instances in a
#     single process. No point re-loading the same file each time.
_MODEL_CACHE: dict[str, Any] = {}
_MODEL_CACHE_LABELS: dict[str, list[str]] = {}


def extract_features(domain: str) -> np.ndarray:
    """Return the 16-feature float32 vector the XGBoost model expects.

    Feature order matches the model's `feature_names_in_`:
        length, digit_ratio, hyphen_count, dot_count, vowel_ratio,
        consonant_ratio, consecutive_digits, consecutive_consonants,
        starts_digit, ends_digit, has_ip_pattern, tld_length,
        subdomain_depth, entropy, has_suspicious_word, is_top1m
    """
    domain = (domain or "").lower().rstrip(".")
    parts = domain.split(".") if domain else [""]
    tld = parts[-1] if len(parts) >= 2 else ""
    sld = parts[-2] if len(parts) >= 2 else parts[0]
    label = sld or ""

    n = len(label) if label else 1
    consonants = sum(1 for c in label if c.isalpha() and c not in "aeiou")
    digits     = sum(1 for c in label if c.isdigit())

    # 1–4: length / digit_ratio / hyphen_count / dot_count
    f_length        = float(len(label))
    f_digit_ratio   = digits / n
    f_hyphen_count  = float(label.count("-"))
    f_dot_count     = float(domain.count("."))

    # 5–6: vowel_ratio / consonant_ratio (over alphabetic chars in the label)
    f_vowel_ratio     = sum(1 for c in label if c in "aeiou") / n
    f_consonant_ratio = consonants / n

    # 7–8: consecutive_digits / consecutive_consonants
    f_cons_digits    = float(_longest_digit_run(label))
    f_cons_consonant = float(_longest_consonant_run(label))

    # 9–10: starts_digit / ends_digit (label, not full domain)
    f_starts_digit = 1.0 if label[:1].isdigit() else 0.0
    f_ends_digit   = 1.0 if label[-1:].isdigit() else 0.0

    # 11: has_ip_pattern — whole domain looks like an IPv4
    f_has_ip = 1.0 if _IP_PATTERN_RE.match(domain) else 0.0

    # 12–13: tld_length / subdomain_depth
    f_tld_length      = float(len(tld))
    f_subdomain_depth = float(max(0, len(parts) - 2))

    # 14: Shannon entropy of the label
    f_entropy = _shannon(label)

    # 15: has_suspicious_word — substring match on the joined domain
    f_has_susp_word = 1.0 if any(w in domain for w in _SUSPICIOUS_WORDS) else 0.0

    # 16: is_top1m — SLD lookup (or full domain) against the loaded list
    sld_dot_tld = f"{sld}.{tld}" if tld else sld
    in_top1m = (sld_dot_tld in _TOP1M) or (domain in _TOP1M)
    f_is_top1m = 1.0 if in_top1m else 0.0

    return np.array(
        [
            f_length, f_digit_ratio, f_hyphen_count, f_dot_count,
            f_vowel_ratio, f_consonant_ratio,
            f_cons_digits, f_cons_consonant,
            f_starts_digit, f_ends_digit, f_has_ip,
            f_tld_length, f_subdomain_depth, f_entropy,
            f_has_susp_word, f_is_top1m,
        ],
        dtype=np.float32,
    )


FEATURE_NAMES = [
    "length", "digit_ratio", "hyphen_count", "dot_count",
    "vowel_ratio", "consonant_ratio",
    "consecutive_digits", "consecutive_consonants",
    "starts_digit", "ends_digit", "has_ip_pattern",
    "tld_length", "subdomain_depth", "entropy",
    "has_suspicious_word", "is_top1m",
]
N_FEATURES = len(FEATURE_NAMES)


# ─── Classifier ───────────────────────────────────────────────────────────────

# Class index → label. The model emits 0/1/2 in this exact order.
LABELS = ["TRUSTED", "SUSPICIOUS", "MALICIOUS"]
RISK_MAP = {"TRUSTED": (0, 30), "SUSPICIOUS": (30, 65), "MALICIOUS": (65, 100)}


class DomainClassifier:
    """
    Wraps a scikit-learn RandomForestClassifier.

    Usage
    ─────
        clf = DomainClassifier(config, logger)
        results = clf.classify_all(["evil.xyz", "google.com", "abc123def.tk"])
    """

    MODEL_PATH = (
        Path(__file__).parent.parent / "models"
        / "dns_xgboost_advanced_model_weighted.pkl"
    )

    # Module-level function exposed as a staticmethod so that
    # callers can do `hasattr(clf, "extract_features")`.
    extract_features = staticmethod(extract_features)

    def __init__(self, config: dict, logger: logging.Logger):
        self.cfg = config.get("ml", {})
        self.log = logger.getChild("DomainML")
        self.labels = list(LABELS)  # may be overridden by model metadata
        self._load_top1m()
        self.model = self._load_model()

    # ─── Resource loading ────────────────────────────────────────────────

    def _load_top1m(self) -> None:
        """Populate the module-level _TOP1M set from a path in config.

        Silent no-op when the path is empty or the file is missing —
        the `is_top1m` feature simply stays 0, the model still works."""
        path_str = (self.cfg.get("top1m_list") or "").strip()
        if not path_str:
            return
        path = Path(path_str)
        if not path.is_absolute():
            path = Path(__file__).parent.parent / path
        if not path.exists():
            self.log.warning("ml.top1m_list not found at %s — feature defaults to 0", path)
            return
        try:
            n = 0
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip().lower().rstrip(".")
                    if not line or line.startswith("#"):
                        continue
                    # Tranco / Umbrella ship CSVs like "1,google.com" —
                    # strip the rank prefix if present.
                    if "," in line:
                        line = line.split(",", 1)[1].strip()
                    if line:
                        _TOP1M.add(line); n += 1
            self.log.info("Loaded %d entries from top1m list %s", n, path)
        except Exception as e:
            self.log.warning("Could not read top1m list %s: %s", path, e)

    # ─── Public API ───────────────────────────────────────────────────────

    def classify_all(self, domains: list[str]) -> list[dict]:
        return [self.classify(d) for d in domains]

    def classify(self, domain: str) -> dict:
        domain_clean = (domain or "").lower().rstrip(".")

        if domain_clean in _WHITELIST:
            # Whitelist domains skip feature extraction entirely; flags are
            # computed lazily by _make_result if a caller actually reads them.
            return self._make_result(domain_clean, "TRUSTED", 0.97, 5)

        # ── Brand-impersonation hard rule (fires regardless of ML) ──
        # If a protected brand appears in the domain string AND the TLD
        # is one of the abused free / wrong-target TLDs, override the
        # ML verdict — these are credential-harvest pages (e.g.
        # bsnl.login.com.ml). Caught even when the ML model says
        # TRUSTED. See _check_brand_impersonation below for the lists.
        brand_hit = _check_brand_impersonation(domain_clean)
        if brand_hit is not None:
            feats_v1 = extract_features(domain_clean)
            return self._make_result(
                domain_clean,
                "MALICIOUS",
                0.95,
                95,
                feats=feats_v1,
                extra_flags=["BRAND_IMPERSONATION", f"IMPERSONATES_{brand_hit['brand'].upper()}"],
            )

        # v2/v3 path — binary LightGBM on (31 handcrafted + 8 192 char
        # n-grams). See DNS_MODEL_TRANING/train_v{2,3}*.py for feature
        # engineering and the trained threshold (~0.32 vs the default
        # 0.5). v3 adds Cisco Umbrella + synthetic CDN benigns + brand-
        # squat phish + isotonic calibration on top of v2.
        if getattr(self, "_is_v2", False) and self.model is not None:
            try:
                feats_v1 = extract_features(domain_clean)        # for flags
                p_sus = float(self._v2_predict_proba(domain_clean))
                if p_sus >= self._v2_threshold:
                    # Above-threshold → MALICIOUS at high prob, SUSPICIOUS otherwise.
                    label = "MALICIOUS" if p_sus >= 0.75 else "SUSPICIOUS"
                else:
                    label = "TRUSTED"
                confidence = float(max(p_sus, 1.0 - p_sus))
                risk_score = int(round(p_sus * 100))
                return self._make_result(
                    domain_clean, label, confidence, risk_score, feats=feats_v1,
                )
            except Exception as e:
                self.log.debug("v2 model predict failed for %s: %s", domain, e)

        feats = extract_features(domain_clean)

        if self.model is not None:
            try:
                proba = self.model.predict_proba([feats])[0]
                cls_idx = int(np.argmax(proba))
                label = self.labels[cls_idx] if cls_idx < len(self.labels) \
                    else "SUSPICIOUS"
                confidence = float(proba[cls_idx])
                risk_score = self._proba_to_risk(proba)
                # Feed the already-computed feature vector through so
                # _get_flags doesn't re-extract it in _make_result.
                return self._make_result(
                    domain_clean, label, confidence, risk_score, feats=feats,
                )
            except Exception as e:
                self.log.debug("Model predict failed for %s: %s", domain, e)

        return self._heuristic(domain_clean, feats)

    def _v2_predict_proba(self, domain: str) -> float:
        """Run the v2 feature pipeline + model → P(suspicious)."""
        # Lazy-import the v2 extractor so the v1 install doesn't need
        # DNS_MODEL_TRANING on PYTHONPATH.
        if self._v2_extract is None:
            import sys
            from pathlib import Path
            v2_dir = (Path(__file__).resolve().parent.parent / "DNS_MODEL_TRANING")
            if str(v2_dir) not in sys.path:
                sys.path.insert(0, str(v2_dir))
            from train_v2_colab import (                         # noqa
                extract_handcrafted_features, _train_lm,
            )
            # Train the LM once per process so per-zone perplexity is meaningful.
            try:
                import zipfile, pandas as pd
                z = v2_dir / "data_v2" / "tranco-1m.zip"
                if z.exists():
                    with zipfile.ZipFile(z) as zf:
                        with zf.open(zf.namelist()[0]) as f:
                            sample = pd.read_csv(f, header=None,
                                                 names=["rank", "domain"]).head(50_000)
                    _train_lm(sample["domain"].tolist(), k=4)
            except Exception:
                pass
            self._v2_extract = extract_handcrafted_features
        from scipy.sparse import hstack, csr_matrix
        import numpy as np
        hand = self._v2_extract(domain).reshape(1, -1)
        char = self._v2_vectorizer.transform([domain])
        X = hstack([csr_matrix(hand), char], format="csr")
        return float(self.model.predict_proba(X)[0, 1])

    # ─── Heuristic fallback ───────────────────────────────────────────────

    def _heuristic(self, domain: str, feats: np.ndarray) -> dict:
        # Feature indices match the new 16-feature vector:
        # 0=length 1=digit_ratio 2=hyphen_count 3=dot_count
        # 4=vowel_ratio 5=consonant_ratio 6=cons_digits 7=cons_consonant
        # 8=starts_digit 9=ends_digit 10=has_ip 11=tld_length
        # 12=subdomain_depth 13=entropy 14=has_susp_word 15=is_top1m
        score = 0.0
        label_len     = feats[0]
        digit_ratio   = feats[1]
        cons_digits   = feats[6]
        cons_consonant = feats[7]
        has_ip        = feats[10]
        tld_length    = feats[11]
        entropy       = feats[13]
        has_susp_word = feats[14]
        is_top1m      = feats[15]

        if is_top1m >= 1.0:
            return self._make_result(domain, "TRUSTED", 0.92, 5, feats=feats)

        if 10 <= label_len <= 24:
            score += 0.15
        elif label_len > 24:
            score += 0.25

        if entropy > 3.8:
            score += 0.25
        elif entropy > 3.2:
            score += 0.10

        if digit_ratio > 0.3 or cons_digits >= 4:
            score += 0.20

        if cons_consonant >= 5:
            score += 0.25
        elif cons_consonant >= 4:
            score += 0.10

        # Free-TLD heuristic (no table — long TLDs are correlated with abuse).
        if tld_length >= 4:
            score += 0.10

        if has_susp_word >= 1.0:
            score += 0.20

        if has_ip >= 1.0:
            score += 0.30

        score = min(score, 1.0)
        risk = int(score * 100)

        if risk >= 65:
            label, conf = "MALICIOUS", round(0.55 + score * 0.35, 2)
        elif risk >= 30:
            label, conf = "SUSPICIOUS", round(0.50 + score * 0.30, 2)
        else:
            label, conf = "TRUSTED", round(0.90 - score * 0.50, 2)

        # Reuse the feature vector for flag derivation — avoids a second
        # extract_features pass inside _get_flags.
        return self._make_result(domain, label, min(conf, 0.99), risk,
                                 feats=feats)

    # ─── Helpers ──────────────────────────────────────────────────────────

    def _proba_to_risk(self, proba: np.ndarray) -> int:
        """Convert a per-class probability vector to a 0–100 risk score."""
        # Map per label name so the score is stable regardless of class order.
        weights = {"TRUSTED": 0.0, "SUSPICIOUS": 50.0, "MALICIOUS": 90.0}
        total = 0.0
        for i, p in enumerate(proba):
            name = self.labels[i] if i < len(self.labels) else ""
            total += weights.get(name, 50.0) * float(p)
        return max(0, min(int(total), 100))

    @staticmethod
    def _make_result(domain: str, label: str, confidence: float,
                     risk_score: int,
                     feats: Optional[np.ndarray] = None,
                     extra_flags: Optional[list] = None) -> dict:
        """Assemble the per-domain result dict.

        When *feats* is supplied the caller has already computed the
        feature vector; passing it through avoids the (otherwise) second
        :func:`extract_features` call inside :meth:`_get_flags`.

        *extra_flags* are appended to the auto-derived heuristic flags
        — used by the brand-impersonation rule to surface
        ``BRAND_IMPERSONATION`` / ``IMPERSONATES_<BRAND>`` tags.
        """
        flags = DomainClassifier._get_flags(domain, feats=feats)
        if extra_flags:
            for f in extra_flags:
                if f and f not in flags:
                    flags.append(f)
        return {
            "domain":     domain,
            "label":      label,
            "risk_score": risk_score,
            "confidence": round(float(confidence), 3),
            "flags":      flags,
        }

    @staticmethod
    def _get_flags(domain: str,
                   feats: Optional[np.ndarray] = None) -> list[str]:
        """Derive interpretable risk flags from the 16-feature vector.

        Indices: 0=length 1=digit_ratio 2=hyphen_count 3=dot_count
        4=vowel_ratio 5=consonant_ratio 6=cons_digits 7=cons_consonant
        8=starts_digit 9=ends_digit 10=has_ip 11=tld_length
        12=subdomain_depth 13=entropy 14=has_susp_word 15=is_top1m
        """
        if feats is None:
            feats = extract_features(domain)
        flags: list[str] = []
        if feats[13] > 3.8:
            flags.append("HIGH_ENTROPY")
        if feats[7] >= 4:
            flags.append("DGA_CONSONANT_CLUSTER")
        if feats[1] > 0.3:
            flags.append("HIGH_DIGIT_RATIO")
        if feats[6] >= 4:
            flags.append("LONG_DIGIT_RUN")
        # TLD tier is no longer a feature; derive abuse signals from the
        # full domain via the static _TLD_TIER table.
        parts = (domain or "").split(".")
        tld = parts[-1] if len(parts) >= 2 else ""
        tier = _TLD_TIER.get(tld, 1)
        if tier >= 3:
            flags.append("FREE_TLD")
        elif tier == 2:
            flags.append("ABUSED_TLD")
        if feats[12] > 3:
            flags.append("DEEP_SUBDOMAIN")
        if feats[0] > 30:
            flags.append("VERY_LONG_DOMAIN")
        if feats[10] >= 1.0:
            flags.append("IP_LITERAL")
        if feats[14] >= 1.0:
            flags.append("SUSPICIOUS_WORD")
        if feats[15] >= 1.0:
            flags.append("TOP1M_KNOWN")
        return flags

    # ─── Model loading ────────────────────────────────────────────────────

    def _load_model(self) -> Optional[Any]:
        model_path = Path(self.cfg.get("model_path", self.MODEL_PATH))
        if not model_path.is_absolute():
            model_path = Path(__file__).parent.parent / model_path
        if not model_path.exists():
            self.log.info(
                "No trained model found at %s — using heuristic scoring",
                model_path,
            )
            return None

        # Process-wide cache short-circuit — see _MODEL_CACHE doc above.
        # After fork(), Pool workers inherit a populated cache from the
        # parent and skip the joblib.load entirely. Without this, 14
        # workers would call joblib.load on the same XGBoost pickle in
        # parallel and deadlock inside xgboost's native deserializer.
        key = str(model_path.resolve())
        if key in _MODEL_CACHE:
            cached_labels = _MODEL_CACHE_LABELS.get(key)
            if cached_labels:
                self.labels = list(cached_labels)
            self.log.debug("Reusing cached ML model for %s", model_path)
            return _MODEL_CACHE[key]

        # joblib first — handles XGBoost pickles correctly (they stash
        # native booster bytes that stdlib pickle chokes on). Fall back
        # to stdlib pickle for the legacy dict-wrapped sklearn payload.
        #
        # XGBoost emits a noisy UserWarning during pickle deserialization
        # when the persisted booster was saved by a different xgboost
        # version than the one currently installed. Predictions still
        # work; the warning is purely informational, so suppress it
        # locally rather than letting it spam every process startup.
        import warnings
        obj = None
        if joblib is not None:
            try:
                with warnings.catch_warnings():
                    warnings.filterwarnings(
                        "ignore",
                        message=r".*If you are loading a serialized model.*",
                        category=UserWarning,
                    )
                    obj = joblib.load(model_path)
            except Exception as e:
                self.log.debug("joblib.load(%s) failed: %s", model_path, e)
        if obj is None:
            try:
                with warnings.catch_warnings():
                    warnings.filterwarnings(
                        "ignore",
                        message=r".*If you are loading a serialized model.*",
                        category=UserWarning,
                    )
                    with open(model_path, "rb") as f:
                        obj = pickle.load(f)
            except Exception as e:
                self.log.warning(
                    "Could not load model %s: %s — using heuristics",
                    model_path, e,
                )
                return None

        # Dict-wrapped (preferred): carries metadata.
        if isinstance(obj, dict) and "model" in obj:
            model = obj["model"]
            labels = obj.get("labels")
            feature_names = obj.get("feature_names")

            # v2 detection — the v2 pickle (DNS_MODEL_TRANING/train_v2_colab.py)
            # carries a sklearn HashingVectorizer + 31 handcrafted features
            # adding up to 8 223 sparse columns. Production classify()
            # has to use the v2 feature pipeline instead of the legacy
            # 16-feature path.
            v2_vec = obj.get("char_vectorizer")
            if v2_vec is not None:
                self._v2_vectorizer = v2_vec
                self._v2_threshold  = float(obj.get("threshold", 0.5))
                self._v2_extract    = None  # lazy-loaded
                # Binary classifier in the v2 pickle → labels are
                # {benign, suspicious}. Promote suspicious to MALICIOUS
                # when probability is high enough; SUSPICIOUS otherwise.
                self.labels = ["TRUSTED", "MALICIOUS"]
                self._is_v2 = True
                self.log.info(
                    "Loaded v2 ML model from %s "
                    "(31 handcrafted + %d char-n-grams)",
                    model_path, obj.get("n_charngram", 8192),
                )
                _MODEL_CACHE[key] = model
                _MODEL_CACHE_LABELS[key] = list(self.labels)
                return model

            if labels and isinstance(labels, list):
                self.labels = [str(x) for x in labels]
            if feature_names and list(feature_names) != FEATURE_NAMES:
                self.log.error(
                    "Model feature set mismatch: model expects %d features "
                    "(%s); classifier produces %d (%s). Falling back to "
                    "heuristics.",
                    len(feature_names), feature_names,
                    N_FEATURES, FEATURE_NAMES,
                )
                return None
            if not self._check_feature_count(model):
                return None
            self.log.info(
                "Loaded ML model from %s (labels=%s)", model_path, self.labels
            )
            _MODEL_CACHE[key] = model
            _MODEL_CACHE_LABELS[key] = list(self.labels)
            return model

        # Raw sklearn estimator (legacy).
        if hasattr(obj, "predict_proba"):
            if not self._check_feature_count(obj):
                return None
            self.log.info(
                "Loaded ML model from %s (raw estimator, no embedded "
                "labels — assuming %s)", model_path, self.labels,
            )
            _MODEL_CACHE[key] = obj
            _MODEL_CACHE_LABELS[key] = list(self.labels)
            return obj

        self.log.warning(
            "Unrecognised model format in %s (type=%s) — using heuristics",
            model_path, type(obj).__name__,
        )
        return None

    def _check_feature_count(self, model: Any) -> bool:
        """Return True if *model* accepts exactly :data:`N_FEATURES` features."""
        n = getattr(model, "n_features_in_", None)
        if n is None or n == N_FEATURES:
            return True
        self.log.error(
            "Model feature-count mismatch: model=%d, classifier=%d. "
            "Retrain the model with analyzer.domain_classifier.extract_features. "
            "Falling back to heuristics.",
            n, N_FEATURES,
        )
        return False
