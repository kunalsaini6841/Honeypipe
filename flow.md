# HoneyPipe v7 — End-to-end Flow

This document traces a PCAP from the moment it lands in `PCAP_data/` to the badge an analyst sees in their browser, plus the nightly loops that keep the rules and ML model fresh.

Five complementary views:

1. [Big picture](#1-big-picture-end-to-end) — single page, PCAP → badge in the dashboard
2. [Pipeline detail](#2-pipeline-detail-inside-mainpy) — what happens inside `main.py` for one PCAP
3. [Storage flow](#3-storage-flow-who-writes-what-who-reads-what) — who writes/reads each of the four stores
4. [Active-learning round-trip](#4-active-learning-round-trip) — click 👍/👎 → nightly retrain → next-day better classifications
5. [Scheduled jobs](#5-scheduled-jobs) — what the cron lines do

---

## 1. Big picture (end-to-end)

```
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                                                                                        │
 │  HoneyPipe v7 — one PCAP, end to end                                                   │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘

   ┌─────────────────────┐
   │   PCAP arrives      │   drop file into PCAP_data/  OR  POST /api/upload from the dashboard
   └─────────┬───────────┘
             │
             ▼
   ┌─────────────────────┐
   │  main.py watcher    │   process_existing_on_start: true + filesystem watch
   │                     │   spawns a multiprocessing.Pool worker per PCAP
   └─────────┬───────────┘
             │
             ▼
   ┌──────────────────────────────────────────────────────────────────────────────────────┐
   │  Pipeline (4 steps; parallelism inside Steps 1–2)                                    │
   │                                                                                      │
   │   STEP 1   Suricata  │  Zeek  │  scapy-raw      (parallel; CPU-bound)               │
   │   STEP 2   IntelMerge │ IPProfiler + Beacon + HASSH    (thread pair)                │
   │   STEP 3   DomainML  (XGBoost batch classify)                                       │
   │   STEP 3b  DNSAnomaly (upgrade tunneling zones in-place)                            │
   │   STEP 4   ReportWriter  →  disk + SQLite + ES                                      │
   └─────────┬────────────────────────────┬─────────────────────────────┬─────────────────┘
             │ writes 4 stores in parallel:                              │
             ▼                            ▼                              ▼
     ┌───────────────┐         ┌────────────────────┐         ┌────────────────────┐
     │   DISK        │         │  SQLite            │         │  Elasticsearch     │
     │   report.json │         │  index.sqlite      │         │  honeypipe-ops-*   │
     │   csv/txt     │         │  file_intel.sqlite │         │  (operational)     │
     │               │         │  hassh_stats       │         │  honeypipe-*       │
     │               │         │  ml_feedback       │         │  (forensic)        │
     └───────┬───────┘         └────────────┬───────┘         └────────┬───────────┘
             │                              │                          │
             │   All three stores are queried by the API layer →       │
             ▼                              ▼                          ▼
   ┌──────────────────────────────────────────────────────────────────────────────────────┐
   │                                                                                      │
   │   api.py (Flask, :5000) — 50-ish endpoints in four families:                         │
   │     /api/day/<DATE>/{ips,zeek,aggregate,triage.zip}   day-scoped operational view    │
   │     /api/ops/{jobs,threat_ips,urls,domains,zeek,...}  generic operational tabs       │
   │     /api/jobs[/<id>/{ips,domains,zeek}]               per-PCAP detail                │
   │     /api/{ml,forensic,live,upload,health}             feedback / search / streaming  │
   │                                                                                      │
   └─────────┬────────────────────────────────────────────────────────────────────────────┘
             │
             ▼
   ┌──────────────────────────────────────────────────────────────────────────────────────┐
   │   templates/dashboard.html (single-page, vanilla JS, 8 tabs)                         │
   │                                                                                      │
   │     Overview · Threat IPs · IP Profiles · Domains · URLs · Zeek Logs · Reports ·     │
   │     Forensic · PCAP Upload · Logs · Settings                                         │
   │                                                                                      │
   │     Badges rendered per row:                                                         │
   │        🦠 file hash matched VT/MISP malware     📛 suspicious-looking filename       │
   │        📡 beacon (C2 heartbeat / DNS tunnel)   🔑 SSH client fingerprint            │
   │        🔁 repeat offender (TDP Phase-1)        ✓/⤴ analyst feedback (👍/👎)         │
   └──────────────────────────────────────────────────────────────────────────────────────┘
             ▲                                  ▲
             │                                  │ analyst clicks 👍 / 👎
             │                                  ▼
             │                ┌────────────────────────────────────┐
             │                │  POST /api/ml/feedback             │
             │                │  → output/ml_feedback.sqlite       │
             │                └────────────────┬───────────────────┘
             │                                 │
             │  nightly cron                   ▼
             │           ┌──────────────────────────────────────────┐
             └───────────┤  scripts/retrain_domain_model.py --swap  │
                         │  fine-tunes XGBoost on feedback (5× wt)  │
                         │  swaps if accuracy improved              │
                         └──────────────────────────────────────────┘
```

---

## 2. Pipeline detail (inside main.py)

What the four pipeline steps actually do for one PCAP:

```
                    one PCAP file
                          │
                          ▼
    ┌─────────────────────────────────────────────────────────────────────────┐
    │ STEP 1 — three things in parallel (multi-process)                       │
    │                                                                         │
    │   ┌─────────────┐    ┌──────────────────┐    ┌────────────────────┐    │
    │   │ Suricata    │    │ Zeek             │    │ scapy raw scan     │    │
    │   │ runs        │    │ runs all default │    │ walks every byte   │    │
    │   │ suricata.   │    │ scripts + custom:│    │ for URLs / base64  │    │
    │   │ rules       │    │   hash-all-files │    │ / URL-encoded      │    │
    │   │             │    │   hassh.zeek     │    │                    │    │
    │   │ produces:   │    │ produces:        │    │ produces:          │    │
    │   │   eve.json  │    │   conn.log dns.. │    │   raw_intel.urls,  │    │
    │   │   (alerts)  │    │   http.log ssh.. │    │   .domains,        │    │
    │   │             │    │   files.log      │    │   .base64s         │    │
    │   │             │    │   ssl.log smtp.. │    │                    │    │
    │   └──────┬──────┘    └────────┬─────────┘    └──────────┬─────────┘    │
    └──────────┼─────────────────────┼─────────────────────────┼──────────────┘
               │                     │                         │
               └──────────┬──────────┴─────────────────────────┘
                          │ (Suricata alerts + Zeek logs + raw intel)
                          ▼
    ┌─────────────────────────────────────────────────────────────────────────┐
    │ STEP 2 — two things in parallel (threads)                               │
    │                                                                         │
    │   ┌─────────────────────┐    ┌────────────────────────────────────┐    │
    │   │ IntelMerge          │    │ IPProfiler                         │    │
    │   │ - merge urls/       │    │ - ingest conn/http/dns/ssl/smtp/   │    │
    │   │   domains from      │    │   files/suricata per-IP            │    │
    │   │   zeek_http + raw   │    │ - GeoIP lookup                     │    │
    │   │ - decode base64s    │    │ - cloud-CIDR + scanner-subnet tag  │    │
    │   │ - extract IOC text  │    │ - ip_history join (persistence)    │    │
    │   │                     │    │ - classify 16 behaviour categories │    │
    │   │                     │    │ - compute risk_score (0–100)       │    │
    │   │                     │    │                                    │    │
    │   │                     │    │ then in same worker:               │    │
    │   │                     │    │   BeaconDetector (conn.log)        │    │
    │   │                     │    │   HASSH analyzer (ssh.log)         │    │
    │   │                     │    │ both stamp fields on the same      │    │
    │   │                     │    │ profile dict (no second pass)      │    │
    │   └─────────┬───────────┘    └────────────┬───────────────────────┘    │
    │             │                              │                            │
    │             ▼                              ▼                            │
    │       intel dict                  list[ip_profile dict]                 │
    │       (urls, domains,             one per unique IP                     │
    │        base64s)                                                         │
    └──────────────┬──────────────────────────────┬───────────────────────────┘
                   │                              │
                   ▼                              │
    ┌──────────────────────────────┐              │
    │ STEP 3 — DomainML batch      │              │
    │                              │              │
    │   XGBoost classifies every   │              │
    │   domain string in           │              │
    │   intel.domains              │              │
    │                              │              │
    │   produces: list[domain_     │              │
    │   intel dict] with label,    │              │
    │   risk_score, confidence,    │              │
    │   flags                      │              │
    └─────────────┬────────────────┘              │
                  │                                │
                  ▼                                │
    ┌──────────────────────────────┐               │
    │ STEP 3b — DNSAnomaly         │               │
    │                              │               │
    │   group dns.log queries by   │               │
    │   zone; for each zone score  │               │
    │   entropy + label_len +      │               │
    │   qpm + qtype mix; for       │               │
    │   tunneling zones, upgrade   │               │
    │   matching domain_intel row  │               │
    │   in-place (label=MALICIOUS, │               │
    │   flags+=[DNS_TUNNELING],    │               │
    │   risk_score += boost,       │               │
    │   dns_anomaly: {stats…})     │               │
    └─────────────┬────────────────┘               │
                  │                                │
                  └──────────┬─────────────────────┘
                             ▼
    ┌─────────────────────────────────────────────────────────────────────────┐
    │ STEP 4 — ReportWriter                                                   │
    │                                                                         │
    │   build the canonical report dict, then write to:                       │
    │                                                                         │
    │     a) disk:    output/<src>/<DATE>/pcaps/<job_id>/                     │
    │                    report.json + ip_profiles.csv + domain_intel.csv    │
    │                    + summary.json + zeek/* + suricata/*                │
    │                                                                         │
    │     b) sqlite:  output/index.sqlite                                     │
    │                    INSERT jobs, ip_rows, domain_rows                    │
    │                    UPSERT ip_history (TDP Phase-1)                      │
    │                                                                         │
    │     c) ES:      honeypipe-ops-* daily indices                           │
    │                    one doc per ip/url/domain/alert/zeek-row             │
    │                    stable _id where appropriate (re-publish = upsert)   │
    └─────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Storage flow (who writes what, who reads what)

```
                                  WRITERS                                         READERS

                                  main.py                                         api.py
                          (one PCAP processing run)                       (every dashboard request)


    ┌───────────────────┐        write per PCAP:                          read in fallback:
    │                   │ ◀────  report.json, csv, summary,              ── /api/day/<DATE>/aggregate
    │   DISK            │        zeek/, suricata/, intel/                   /api/day/<DATE>/zeek
    │   output/         │                                                   /api/day/<DATE>/triage.zip
    │                   │                                                   (Forensic tab fallback)
    └───────────────────┘


    ┌───────────────────┐        upsert per PCAP:                         read first / always:
    │                   │ ◀────  - jobs table (one row)                   ── /api/jobs
    │   SQLite          │        - ip_rows (one per IP-in-PCAP)              _day_jobs(DATE)
    │   index.sqlite    │        - ip_history (TDP Phase-1 roll-up)          (every endpoint that
    │                   │        - domain_rows                                lists jobs by day)
    └───────────────────┘


    ┌───────────────────┐        upsert per PCAP via es_writer:           read first (primary):
    │                   │ ◀────  - jobs        (one doc/PCAP)             ── /api/ops/jobs
    │   ES operational  │        - ips         (one doc/IP/PCAP)             /api/ops/threat_ips
    │   honeypipe-      │        - urls        (one doc/URL/PCAP)            /api/ops/urls
    │   ops-*           │        - domains     (one doc/domain/PCAP)         /api/ops/domains
    │                   │        - alerts      (one doc/alert)                /api/ops/zeek
    │                   │        - zeek-*      (one doc/zeek-row, 5 types)    /api/day/<DATE>/ips
    └───────────────────┘                                                     /api/day/<DATE>/zeek
                                                                              /api/day/<DATE>/aggregate
                                                                              (everything above falls
                                                                               back to disk if ES is down)


    ┌───────────────────┐        upsert per PCAP:                         read in pipeline:
    │                   │ ◀────  - file_intel.sqlite (hash→VT verdict)     ── analyzer/file_intel.py
    │   Auxiliary       │        - hassh_stats.sqlite (HASSH→pcap/asn)       analyzer/hassh_analyzer.py
    │   SQLite caches   │                                                    scripts/retrain_domain_model.py
    │                   │ ◀────  - ml_feedback.sqlite                     ── /api/ml/feedback (POST/GET)
    │                   │            (analyst writes; pipeline reads at      /api/ml/stats
    │                   │             nightly-retrain time)
    └───────────────────┘


    ┌───────────────────┐        write at @timestamp = capture time:      read by Forensic tab only:
    │                   │ ◀────  - ips, domains, alerts, zeek-*           ── /api/forensic/search
    │   ES forensic     │          (parallel to ops-* writes, different      free-text + range query
    │   honeypipe-*     │           projection, different mapping)            on @timestamp
    │                   │                                                    multi-day scope
    └───────────────────┘
```

**Key rules of the road:**

- Disk is the **canonical record**. SQLite is an **index of what exists**. ES is a **denormalised query view**.
- Lose any single store, the other two can keep the dashboard alive (`es_backfill.py` rebuilds ES from disk in 10–20 minutes per 1000 PCAPs).
- `honeypipe-ops-*` uses the **processing day** as its date axis; `honeypipe-*` uses the **capture day**.
- Every ES write is via stable `_id` where applicable, so a re-publish overwrites in place (no duplicate docs).

---

## 4. Active-learning round-trip

How the model improves overnight from analyst clicks:

```
                Analyst opens dashboard
                          │
                          ▼
                Domains tab loads
                          │
              GET /api/ml/feedback?limit=1000
                          │   (populates _mlFeedbackCache)
                          ▼
                Per row, render the badge + buttons:
                          │
                          ▼
                ┌──────────────────────────────────────┐
                │   evil.example.com  [MALICIOUS]      │
                │                      [👍]  [👎]      │
                └────────────┬─────────────────────────┘
                             │
                             │  analyst clicks 👎
                             ▼
                  cycle to next label (TRUSTED → SUSPICIOUS → MALICIOUS → TRUSTED)
                             │
                             ▼
               POST /api/ml/feedback
                  body: {
                    domain:          "evil.example.com",
                    label:           "MALICIOUS",          ← correct label
                    original_label:  "TRUSTED",            ← what the model said
                    original_score:  15,
                    analyst:         "alice"               ← localStorage ID
                  }
                             │
                             ▼
               analyzer/ml_feedback.py (MLFeedbackStore.submit)
                  derives confirmed = (label == original_label) ? 1 : 0
                  UPSERT into output/ml_feedback.sqlite
                             │
                             ▼
                  row stored; UI re-renders with ✓/⤴ chip
                             │
                             │
                  ────────── time passes — more feedback accumulates ──────────
                             │
                             ▼
               03:30 cron: scripts/retrain_domain_model.py --swap --min-feedback 20
                  │
                  ├── load output/ml_feedback.sqlite → list[(domain, label)]
                  ├── extract 16 features per row    → X, y
                  ├── weight every row 5×            → sample_weights
                  ├── pad missing classes with eps   → satisfy XGBoost class check
                  ├── load existing model            → joblib.load("models/dns_xgboost*.pkl")
                  ├── baseline accuracy on feedback  → before_acc
                  │
                  ├── xgb.train(xgb_model=booster,   ← incremental boost
                  │             num_boost_round=20)
                  │
                  ├── new accuracy on feedback       → after_acc
                  │
                  └── if after_acc > before_acc:
                         backup old → models/dns_xgboost*.pkl.prev
                         swap new  → models/dns_xgboost*.pkl
                             │
                             ▼
                  Next time main.py spawns a worker, it loads the
                  fresh model → "evil.example.com" now classifies
                  correctly without analyst help.
                             │
                             ▼
               GET /api/ml/stats
                  → total · confirmed · corrected · model_accuracy
                  → tracks convergence: should climb over time
```

---

## 5. Scheduled jobs

```
                          Daily cron lines (suggested)

  ──────────────────────────────────────────────────────────────────────────────────────────

   17 4 * * *   scripts/update_rules.sh --quiet
                 ────────────────────────────────
                 - Pull ET Open + abuse.ch + OISF rules via suricata-update
                 - Validate via `suricata -T` against suricata.yaml
                 - Atomic swap: suricata.rules → suricata.rules.bak (rollback)
                 - Locked with flock so double-firing cron lines do nothing


   30 3 * * *   scripts/retrain_domain_model.py --swap --min-feedback 20
                 ─────────────────────────────────────────────────────────
                 - Loads output/ml_feedback.sqlite (analyst corrections)
                 - Fine-tunes the XGBoost classifier (feedback weight 5×)
                 - Only swaps the production model if accuracy improved
                 - Old model kept as <name>.prev for one-command rollback


   On-demand:   scripts/file_intel_backfill.py --max-lookups 480
                 ────────────────────────────────────────────────
                 - Walk every report.json, run VT lookups on missing hashes
                 - Capped at 480 lookups/day to stay under free VT quota
                 - SQLite cache persists across runs → cache hits are free


   One-shot:    scripts/es_backfill.py
                 ───────────────────────
                 - Re-publish every report.json to ES from scratch
                 - Run after a schema/template change so live indices catch up
                 - Idempotent: stable _ids mean every doc upserts in place
```

---

## TL;DR — one line per layer

```
PCAP_data/  →  main.py  →  Suricata+Zeek+scapy  →  IPProfiler/Beacon/HASSH/DomainML/DNSAnomaly/FileIntel  →  Disk+SQLite+ES  →  api.py  →  dashboard.html
                                                                                                                                       ↑    │
                                                                                                                                       │    ▼
                                                                                                                                 cron  ←  analyst 👍/👎
```
