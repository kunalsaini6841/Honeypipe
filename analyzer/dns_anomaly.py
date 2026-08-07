"""
dns_anomaly.py
──────────────
Detect DNS tunneling / DNS exfil patterns in Zeek dns.log.

Why this exists
───────────────
DNS tunneling is the cheapest exfil channel an attacker can find.
``foo.example.com`` queries are allowed almost everywhere; an implant
packs base64-encoded data into the subdomain labels and the operator
side reassembles them on the authoritative server. The lexical-only
domain classifier in :mod:`analyzer.domain_classifier` doesn't see this
because *example.com* itself looks benign — the attacker doesn't need a
suspicious zone, just a controlled one.

What this module looks at
─────────────────────────
Per registered zone (the rightmost two labels), we score:

* **Shannon entropy** of each subdomain label. Random/base64 strings sit
  around 4.5–5.0 bits/char. English-like ones are ~3.0–3.5. We use the
  max-label entropy as the headline number — one fat random label is
  enough.
* **Label length**. Tunnels use long labels (50–63 chars, near the DNS
  spec limit) to maximise per-query payload. Mean > 30 is suspicious.
* **Query rate**. Bursty traffic to one zone (≥ 10 q/min) suggests
  active exfil, not casual lookups. Single-PCAP captures are short
  enough that this is often the noisy gate.
* **Record-type mix**. Tunnels prefer TXT / NULL / CNAME because they
  carry larger response payloads than A/AAAA. We track the ratio.

Trigger rule
────────────
Flag ``DNS_TUNNELING`` when

    max_label_entropy > 4.0
    AND mean_label_len > 30
    AND (queries_per_minute > 10  OR  txt_null_ratio > 0.5)

The OR on the last clause keeps the rule honest on small captures where
the time window is too short for a stable rate.

Return shape (per flagged zone)
───────────────────────────────
``detect_tunneling(...)`` returns ``{zone: {...}}`` where each value
carries the stats that triggered the flag plus a confidence score so
callers can rank findings::

    {
        "flag":              "DNS_TUNNELING",
        "confidence":        0.78,
        "max_label_entropy": 4.6,
        "mean_label_len":    42.1,
        "max_label_len":     61,
        "queries":           87,
        "queries_per_minute": 22.3,
        "txt_null_ratio":    0.31,
        "qtype_breakdown":   {"TXT": 27, "A": 30, "NULL": 30},
        "sample_queries":    ["xK7e8...example.com", ...],
    }

The annotator (:func:`annotate_domain_results`) merges these into the
``domain_intel`` list so they show up in the dashboard's Domains tab
with a clean ``DNS_TUNNELING`` flag + a SUSPICIOUS/MALICIOUS label
upgrade.
"""
from __future__ import annotations

import logging
import math
from collections import Counter, defaultdict
from typing import Iterable, Optional


# ── Tunables ───────────────────────────────────────────────────────
MIN_QUERIES        = 3        # need this many queries to even score a zone
ENTROPY_THRESHOLD  = 4.0      # bits/char — base64-ish above this
MEAN_LABEL_LEN     = 30       # avg subdomain label length to flag
QPM_THRESHOLD      = 10.0     # queries per minute
TXT_NULL_RATIO     = 0.5      # fraction of queries that are TXT/NULL/CNAME
SAMPLE_QUERIES     = 5        # how many example queries to keep per zone


def _shannon_entropy(s: str) -> float:
    """Bits-per-character entropy of *s*. 0 for empty / single-char."""
    if not s or len(s) < 2:
        return 0.0
    counts = Counter(s)
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _zone_of(query: str) -> str:
    """Return the registered domain (rightmost two labels) for *query*.

    Heuristic, not a real public-suffix lookup. Good enough for
    tunneling detection because the attacker controls the zone and
    we're aggregating per-zone — false-positive zone splits don't
    suppress the signal, they just slice it differently."""
    parts = query.strip('.').split('.')
    if len(parts) < 2:
        return query
    return '.'.join(parts[-2:])


def _score_zone(zone: str, rows: list[dict]) -> dict:
    """Compute stats for one zone and decide whether to flag it."""
    suffix = '.' + zone
    label_lens: list[int] = []
    label_entropies: list[float] = []
    qtypes: list[str] = []
    timestamps: list[float] = []
    sample: list[str] = []

    for r in rows:
        q = (r.get('query') or '').lower().strip().rstrip('.')
        if not q:
            continue
        sub = q[:-len(suffix)] if q.endswith(suffix) else q
        for lbl in sub.split('.'):
            if lbl:
                label_lens.append(len(lbl))
                label_entropies.append(_shannon_entropy(lbl))
        qt = (r.get('qtype_name') or r.get('qtype') or '').upper()
        if qt:
            qtypes.append(qt)
        try:
            ts = float(r.get('ts'))
            if math.isfinite(ts):
                timestamps.append(ts)
        except (TypeError, ValueError):
            pass
        if len(sample) < SAMPLE_QUERIES and q not in sample:
            sample.append(q)

    if not label_lens:
        return {"flagged": False}

    mean_label_len = sum(label_lens) / len(label_lens)
    max_label_len  = max(label_lens)
    max_entropy    = max(label_entropies) if label_entropies else 0.0
    mean_entropy   = sum(label_entropies) / len(label_entropies)

    # Query rate: docs/min over the span of timestamps. If the window
    # is implausibly short (sub-second), use the raw count as a hint
    # instead of a divide-by-tiny rate that inflates QPM into the
    # millions.
    qpm = 0.0
    if len(timestamps) >= 2:
        span = max(timestamps) - min(timestamps)
        if span >= 1.0:
            qpm = len(rows) * 60.0 / span
        else:
            qpm = float(len(rows))

    qtype_breakdown = dict(Counter(qtypes))
    txt_null_like = sum(qtype_breakdown.get(q, 0)
                        for q in ("TXT", "NULL", "CNAME"))
    txt_null_ratio = txt_null_like / len(qtypes) if qtypes else 0.0

    # ── Decision ──
    entropy_hit = max_entropy > ENTROPY_THRESHOLD
    length_hit  = mean_label_len > MEAN_LABEL_LEN
    rate_hit    = qpm > QPM_THRESHOLD
    qtype_hit   = txt_null_ratio > TXT_NULL_RATIO

    flagged = entropy_hit and length_hit and (rate_hit or qtype_hit)

    # Confidence: how far over each threshold we are.
    if flagged:
        entropy_score = min(1.0, (max_entropy - ENTROPY_THRESHOLD) / 1.0)
        length_score  = min(1.0, (mean_label_len - MEAN_LABEL_LEN) / 30.0)
        rate_score    = min(1.0, qpm / (QPM_THRESHOLD * 4))
        qtype_score   = min(1.0, txt_null_ratio)
        confidence = round(
            0.4 * entropy_score
            + 0.3 * length_score
            + 0.2 * rate_score
            + 0.1 * qtype_score, 2
        )
    else:
        confidence = 0.0

    return {
        "flagged":            flagged,
        "flag":               "DNS_TUNNELING" if flagged else "",
        "confidence":         confidence,
        "max_label_entropy":  round(max_entropy, 2),
        "mean_label_entropy": round(mean_entropy, 2),
        "mean_label_len":     round(mean_label_len, 1),
        "max_label_len":      max_label_len,
        "queries":            len(rows),
        "queries_per_minute": round(qpm, 1),
        "txt_null_ratio":     round(txt_null_ratio, 2),
        "qtype_breakdown":    qtype_breakdown,
        "sample_queries":     sample,
    }


def detect_tunneling(dns_rows: Iterable[dict],
                     logger: Optional[logging.Logger] = None
                     ) -> dict[str, dict]:
    """Group *dns_rows* by registered zone and return ``{zone: stats}``
    for any zone whose query traffic looks like tunneling.

    Only flagged zones appear in the result; benign zones are dropped
    so the caller doesn't have to filter."""
    log = logger or logging.getLogger(__name__)
    by_zone: dict[str, list[dict]] = defaultdict(list)
    for r in dns_rows:
        q = (r.get('query') or '').lower().strip().rstrip('.')
        if not q or '.' not in q:
            continue
        by_zone[_zone_of(q)].append(r)

    out: dict[str, dict] = {}
    scanned = 0
    for zone, rows in by_zone.items():
        if len(rows) < MIN_QUERIES:
            continue
        scanned += 1
        stats = _score_zone(zone, rows)
        if stats.get("flagged"):
            out[zone] = stats

    if scanned:
        log.info("  │   DNSAnomaly: scored %d zones, flagged %d as DNS_TUNNELING",
                 scanned, len(out))
    return out


def annotate_domain_results(domain_results: list[dict],
                            dns_rows: Iterable[dict],
                            logger: Optional[logging.Logger] = None) -> int:
    """Run :func:`detect_tunneling` and either *upgrade* the matching
    entry in *domain_results* (bump label, add flag, raise risk) or
    *append* a fresh entry when the zone wasn't classified by the
    lexical ML model. Returns the count of rows changed.

    This is the "ML model can't see this lexically" gap-filler called
    out in the spec — the lexical model only sees the domain string;
    we see the actual query traffic."""
    if not dns_rows:
        return 0
    tunnels = detect_tunneling(dns_rows, logger=logger)
    if not tunnels:
        return 0

    by_domain = {(d.get("domain") or "").lower(): d for d in domain_results}
    changed = 0
    for zone, stats in tunnels.items():
        z = zone.lower()
        existing = by_domain.get(z)
        # Build the flag payload once; reused for upgrade & insert.
        new_flags = ["DNS_TUNNELING"]
        risk = max(75, int(stats["confidence"] * 100))
        if existing is not None:
            flags = list(existing.get("flags") or [])
            if "DNS_TUNNELING" not in flags:
                flags.append("DNS_TUNNELING")
            existing["flags"]      = flags
            existing["label"]      = "MALICIOUS"
            existing["risk_score"] = max(int(existing.get("risk_score") or 0), risk)
            existing["confidence"] = max(float(existing.get("confidence") or 0.0),
                                         float(stats["confidence"]))
            existing["dns_anomaly"] = stats
            changed += 1
        else:
            domain_results.append({
                "domain":            zone,
                "label":             "MALICIOUS",
                "risk_score":        risk,
                "confidence":        float(stats["confidence"]),
                "flags":             new_flags,
                "registered_domain": zone,
                "tld":               zone.rsplit(".", 1)[-1] if "." in zone else "",
                "dns_anomaly":       stats,
            })
            changed += 1
    return changed
