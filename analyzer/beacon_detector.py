"""
beacon_detector.py
──────────────────
Detect C2 beacons in Zeek conn.log.

The pitch
─────────
A C2 beacon is a connection from the implant back to its operator at a
fixed cadence — 60 s ± a tiny jitter, or 5 min, or once an hour. Per-
connection signature analysis (Suricata) can't see them: each individual
packet is unremarkable. The signal lives in the *timing* of the
sequence: 100 calls to the same dst:port, almost evenly spaced, jitter
under 20 %.

This module groups Zeek conn rows by (src, dst, dst_port), computes
inter-arrival statistics for each group with ≥ MIN_CONNS samples, and
emits a per-IP "best beacon" record when the cadence is regular enough
to be suspicious.

The output fields are stamped onto the matching IP profile dict in
place, so downstream code (report writer / ES / dashboard) sees them as
ordinary IP-profile attributes.

Scoring inputs
──────────────
* **Coefficient of variation (CV)** of inter-arrival intervals
  = stddev / mean. A perfect beacon has CV → 0; human/random traffic
  hovers between 0.5 and 2.0. CV < 0.20 is our beacon threshold.

* **FFT peak power ratio**. Project the timestamps onto a binary
  presence signal sampled at the inter-arrival median, take an FFT,
  measure the peak / mean power. A clean periodicity has one tall peak;
  noise has a flat spectrum. peak_ratio > 5.0 → high confidence.

* **Both signals are required** for high confidence; either alone gets
  "candidate" status. Empirically this catches Cobalt Strike, Empire,
  Mythic, and Sliver beacons while keeping the false-positive rate low.

Schema (added to each IP profile dict when a beacon is detected)
────────────────────────────────────────────────────────────────
    "beacon": True,
    "beacon_dst":          "1.2.3.4",
    "beacon_dst_port":     443,
    "beacon_interval_s":   60.04,      # mean inter-arrival in seconds
    "beacon_jitter_pct":   2.7,        # CV expressed as a percent
    "beacon_packets":      87,         # how many beacons we counted
    "beacon_confidence":   0.92,       # 0..1 (CV-weighted, FFT-confirmed)
    "beacon_fft_peak":     12.4,       # peak/mean power ratio
"""
from __future__ import annotations

import logging
import math
from collections import defaultdict
from typing import Iterable, Optional

import numpy as np


# ── Tunables ───────────────────────────────────────────────────────
MIN_CONNS         = 10        # need at least this many calls to score periodicity
MAX_CV            = 0.30      # > 0.30 jitter → ignore (human/randomised traffic)
CONFIDENT_CV      = 0.20      # ≤ 0.20 → beacon-grade jitter
FFT_PEAK_RATIO    = 5.0       # peak/mean power above this → fixed cadence
MIN_INTERVAL_S    = 0.5       # ignore sub-second spam (port-scan bursts)
MAX_INTERVAL_S    = 86400 * 2 # > 2 days between calls → likely not a beacon
MAX_BINS          = 4096      # cap FFT input length so a long capture
                              # doesn't melt CPU on dense traffic


def _safe_float(v) -> Optional[float]:
    if v is None or v == "":
        return None
    try:
        f = float(v)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError):
        return None


def _coefficient_of_variation(intervals: np.ndarray) -> tuple[float, float]:
    """Return (mean, cv). cv = stddev / mean; -1 when mean ≤ 0."""
    mean = float(np.mean(intervals))
    if mean <= 0:
        return mean, -1.0
    cv = float(np.std(intervals)) / mean
    return mean, cv


def _fft_peak_ratio(timestamps: np.ndarray, bin_size_s: float) -> float:
    """Bin the absolute timestamps into a presence vector sampled at
    bin_size_s, then return the peak / mean ratio of the FFT magnitude
    (ignoring the DC bin). High ratio → strong fixed-cadence signal."""
    if bin_size_s <= 0 or len(timestamps) < 4:
        return 0.0
    start, end = timestamps[0], timestamps[-1]
    n_bins = int((end - start) / bin_size_s) + 1
    if n_bins < 4:
        return 0.0
    if n_bins > MAX_BINS:
        # Downsample by widening the bin so the FFT array stays bounded.
        bin_size_s = (end - start) / MAX_BINS
        n_bins = MAX_BINS
    presence = np.zeros(n_bins, dtype=np.float32)
    idx = ((timestamps - start) / bin_size_s).astype(np.int64)
    idx = idx[(idx >= 0) & (idx < n_bins)]
    presence[idx] = 1.0
    spectrum = np.abs(np.fft.rfft(presence - presence.mean()))
    if len(spectrum) < 2:
        return 0.0
    body = spectrum[1:]                # drop DC
    mean_power = float(np.mean(body))
    if mean_power <= 0:
        return 0.0
    return float(np.max(body)) / mean_power


def _score_group(timestamps: np.ndarray) -> Optional[dict]:
    """Return a beacon record for one (src, dst, dport) flow, or None
    when the timing doesn't look beacon-like."""
    if len(timestamps) < MIN_CONNS:
        return None
    timestamps = np.sort(timestamps)
    intervals = np.diff(timestamps)
    # Drop interval outliers (sub-second bursts and multi-day gaps)
    intervals = intervals[(intervals >= MIN_INTERVAL_S) &
                          (intervals <= MAX_INTERVAL_S)]
    if len(intervals) < MIN_CONNS - 1:
        return None

    mean, cv = _coefficient_of_variation(intervals)
    if cv < 0 or cv > MAX_CV:
        return None

    peak_ratio = _fft_peak_ratio(timestamps, max(MIN_INTERVAL_S, mean))

    # Confidence blends jitter and spectrum signal. Both peak when CV→0
    # and peak_ratio→large.
    cv_score    = max(0.0, 1.0 - cv / MAX_CV)           # 1 at cv=0, 0 at cv=MAX_CV
    fft_score   = min(1.0, peak_ratio / (FFT_PEAK_RATIO * 2))
    confidence  = round(0.6 * cv_score + 0.4 * fft_score, 2)

    # Require at least the CV gate; FFT alone isn't enough.
    if cv > CONFIDENT_CV and peak_ratio < FFT_PEAK_RATIO:
        # Weak signal — skip rather than spam the dashboard with
        # marginal candidates.
        return None

    return {
        "beacon_interval_s":  round(mean, 2),
        "beacon_jitter_pct":  round(cv * 100, 1),
        "beacon_packets":     int(len(timestamps)),
        "beacon_confidence":  confidence,
        "beacon_fft_peak":    round(peak_ratio, 2),
    }


def detect_beacons(conn_rows: Iterable[dict],
                   logger: Optional[logging.Logger] = None
                   ) -> dict[str, dict]:
    """Scan a Zeek conn.log iterable; return ``{src_ip: best_beacon}``.

    "Best beacon" = the (dst, dst_port) flow from this src with the
    highest confidence. An attacker's implant often beacons to several
    redirectors; the strongest one is the most useful to surface.
    """
    log = logger or logging.getLogger(__name__)
    groups: dict[tuple, list[float]] = defaultdict(list)
    for r in conn_rows:
        src   = r.get("id.orig_h")
        dst   = r.get("id.resp_h")
        dport = r.get("id.resp_p")
        ts    = _safe_float(r.get("ts"))
        if not src or not dst or dport is None or ts is None:
            continue
        groups[(src, dst, int(dport))].append(ts)

    out: dict[str, dict] = {}
    scanned = matched = 0
    for (src, dst, dport), ts_list in groups.items():
        if len(ts_list) < MIN_CONNS:
            continue
        scanned += 1
        rec = _score_group(np.asarray(ts_list, dtype=np.float64))
        if rec is None:
            continue
        matched += 1
        rec["beacon"]          = True
        rec["beacon_dst"]      = dst
        rec["beacon_dst_port"] = int(dport)
        prev = out.get(src)
        if prev is None or rec["beacon_confidence"] > prev["beacon_confidence"]:
            out[src] = rec

    if scanned:
        log.info("  │   BeaconDetector: scored %d flows, flagged %d beacons "
                 "(across %d source IPs)", scanned, matched, len(out))
    return out


def annotate_profiles(ip_profiles: list[dict],
                      conn_rows: Iterable[dict],
                      logger: Optional[logging.Logger] = None) -> int:
    """Run :func:`detect_beacons` on *conn_rows* and stamp the result
    onto matching ``ip_profiles`` entries. Returns count of profiles
    enriched."""
    if not ip_profiles or not conn_rows:
        return 0
    beacons = detect_beacons(conn_rows, logger=logger)
    if not beacons:
        return 0
    enriched = 0
    for prof in ip_profiles:
        rec = beacons.get(prof.get("ip"))
        if rec:
            prof.update(rec)
            enriched += 1
    return enriched
