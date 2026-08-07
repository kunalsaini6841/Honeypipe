# HoneyPipe v7 — Architecture

HoneyPipe is a self-hosted PCAP analysis pipeline for **honeypot threat triage**. It watches a directory of `.pcap` captures, runs them through Suricata + Zeek, layers eight additional analyzers on top, persists the result in three places (disk, SQLite, Elasticsearch), and serves a Flask dashboard that answers the analyst's three questions: *what attacked us today, what's worth pivoting on, and is the same actor coming back?*

This document covers the moving parts of the system end-to-end. It's the map you read **before** changing anything in production.

---

## 1. The one-paragraph version

A user (or a watchdog) drops a PCAP into `PCAP_data/`. `main.py` picks it up, runs Suricata for signature detection and Zeek for protocol parsing in parallel, then layers nine analyzers on top — IP profiler, domain ML classifier, file-hash threat-intel, IP-reputation, beacon detector, DNS-tunneling detector, HASSH (SSH fingerprinting), DNS-anomaly, and active-learning feedback. The result is a `report.json` per PCAP, plus rows in a SQLite index, plus per-section docs in two families of Elasticsearch indices. `api.py` is a Flask app that serves a single-page dashboard (`templates/dashboard.html`) which reads from those three stores and renders eight tabs of triage data with rich UI badges.

---

## 2. Top-level layout

```
project_honeypot-v7/
├── main.py                     entrypoint — watches PCAP_data, drives one PCAP through the pipeline
├── api.py                      Flask app — REST endpoints + HTML dashboard
├── run_all.py                  one-shot launcher: spawns main.py + api.py + browser
├── config.py                   loads + validates config.yaml; sets defaults
├── config.yaml                 single source of truth for every knob (paths, timeouts, API keys, thresholds)
├── analyzer/
│   ├── suricata_runner.py      shell-out to Suricata; parses eve.json
│   ├── zeek_runner.py          shell-out to Zeek; parses TSV logs; loads custom scripts (hash-all, hassh)
│   ├── zeek_scripts/           Zeek scripts we ship and load at runtime
│   │   ├── hash-all-files.zeek attach md5/sha1/sha256 analyzers to every fa_file
│   │   └── hassh.zeek          SSH client/server algorithm fingerprinting (JA3-for-SSH)
│   ├── intel_extractor.py      URL / domain / base64 / URL-encoded payload extraction from raw bytes
│   ├── ip_profiler.py          per-IP behaviour classification + risk scoring (16 categories)
│   ├── domain_classifier.py    XGBoost classifier (16 lexical features → TRUSTED/SUSPICIOUS/MALICIOUS)
│   ├── file_intel.py           VirusTotal / MISP hash enrichment with SQLite cache + token-bucket rate limiter
│   ├── beacon_detector.py      C2-callback periodicity scoring (CV + FFT on conn.log inter-arrivals)
│   ├── dns_anomaly.py          DNS-tunneling / exfil heuristics (entropy + label length + qpm + qtype mix)
│   ├── hassh_analyzer.py       SSH-client fingerprint tracking + cross-PCAP roll-up + blocklist match
│   ├── ml_feedback.py          analyst-correction storage for the domain classifier (active-learning loop)
│   ├── cloud_ip_filter.py      CIDR + ASN-keyword whitelist of cloud / CDN / scanner infrastructure
│   ├── case_aggregator.py      merge per-PCAP rows into per-day aggregates (dashboard's "by day" view)
│   ├── es_writer.py            publish per-section docs to honeypipe-ops-* daily indices
│   ├── es_ops.py               READ side: query helpers for /api/ops/* endpoints
│   ├── index_db.py             SQLite "index of what exists" (jobs, ip_rows, domain_rows, ip_history)
│   └── report_writer.py        orchestrates final report build (json/csv/txt) + ES publish
├── scripts/
│   ├── es_backfill.py          re-publish every report.json to ES (after schema changes)
│   ├── file_intel_backfill.py  walk report.json files, run VT lookups on stale hashes
│   ├── retrain_domain_model.py active-learning fine-tune: feedback rows weighted 5× into XGBoost
│   ├── update_rules.sh         daily Suricata rule refresh via suricata-update
│   ├── make_test_pcap.py       generate a synthetic EICAR-over-HTTP test PCAP
│   ├── make_dns_tunnel_pcap.py generate a synthetic DNS-tunneling test PCAP
│   └── build_ppt*.py           internal slide-deck builders (architecture / implementation)
├── suricata.yaml               Suricata config (HOME_NET, eve-log shape, app-layer enables, rule paths)
├── suricata/                   Suricata rules + caches
│   ├── rules/                  suricata.rules (~105k rules), local.rules, classification.config
│   ├── cache/                  Suricata FastPattern caches
│   └── update/                 suricata-update staging dir
├── elk/
│   ├── docker-compose.elk.yml  Elasticsearch + Kibana stack
│   ├── start-elk.sh / stop-elk.sh
│   ├── load-templates.sh       PUT every index template into ES
│   └── logstash/templates/     12 index-template JSON files (mappings + ILM)
├── templates/
│   └── dashboard.html          5.5k-line single-page app (vanilla JS) — eight tabs
├── models/                     pickled XGBoost classifier (+ RF legacy + reweighted variant)
├── PCAP_data/                  watched dir — drop PCAPs here, pipeline auto-picks them up
├── output/                     per-PCAP reports + SQLite indexes + enrichment caches
│   ├── live/<DATE>/pcaps/<job_id>/   report.json, csv, summary.json, zeek/*, suricata/*, intel/
│   ├── manual/<case>/...             same shape for upload-page submissions
│   ├── index.sqlite                  unified index (jobs, ip_rows, domain_rows, ip_history)
│   ├── file_intel.sqlite             VT/MISP hash cache (persistent across runs)
│   ├── hassh_stats.sqlite            cross-PCAP HASSH roll-up
│   └── ml_feedback.sqlite            analyst corrections for the domain classifier
└── PCAP_uploads/               temporary spool for dashboard-uploaded PCAPs
```

---

## 3. Process model

Three Python processes work together. `run_all.py` is the launcher that spawns the first two:

```
                 +------------------+
                 |   run_all.py     |    one-shot launcher
                 +--------+---------+
                          | spawns
              +-----------+-----------+
              v                       v
     +-----------------+      +-----------------+
     |    main.py      |      |     api.py      |    Flask, :5000
     |   (pipeline)    |      | (dashboard API) |
     +--------+--------+      +--------+--------+
              |                        |
              |                        +-- queries:
              |                        |     output/index.sqlite
              |                        |     output/<source>/<case>/report.json
              |                        |     honeypipe-ops-* (ES)
              |                        |     honeypipe-*     (ES, "forensic" view)
              |                        |
              | writes/produces:
              |   output/live/<DATE>/pcaps/<job_id>/report.json
              |   output/index.sqlite                          (jobs, ip_rows, ip_history, domain_rows)
              |   output/file_intel.sqlite                     (hash -> VT verdict cache)
              |   output/hassh_stats.sqlite                    (HASSH -> pcap/asn counts)
              |   output/ml_feedback.sqlite                    (analyst corrections)
              |   honeypipe-ops-* daily indices via es_writer  (one doc per ip/url/domain/alert/zeek-row)
              |
     +-----------------+
     | Elasticsearch   |    :9200 — daily indices, ILM-managed
     +-----------------+
```

`main.py` and `api.py` share **no in-memory state**. All cross-process communication is through the four SQLite files + Elasticsearch + the on-disk `report.json` files. This means:

- `api.py` can be restarted (e.g. to pick up a code change) without losing any data.
- `main.py` can be killed mid-run; the next start resumes from the next un-processed PCAP.
- Either can scale out independently — `api.py` is mostly read-bound on ES; `main.py` is CPU-bound on Zeek + Suricata.

---

## 4. Per-PCAP pipeline — main.py

When `main.py` picks up a PCAP, it runs **four sequential steps**, with parallel work inside steps 1 and 2:

```
STEP 1  (parallel)
   ├── Suricata     →  eve.json                            signature alerts
   ├── Zeek         →  conn/dns/http/ssl/smtp/files/ssh.log protocol parsing + file extraction + HASSH
   └── scapy-raw    →  raw-payload strings                  byte-level IOC harvesting

STEP 2  (parallel — thread pair)
   ├── IntelMerge   →  raw_intel.{urls, domains, base64s}  merge IOCs from scapy + zeek_http + base64-decode
   └── IPProfiler   →  per-IP behaviour profiles            score 16 categories, GeoIP, cloud-CIDR, persistence
        │                                                     │
        │                                                     ├── BeaconDetector  (conn.log)         📡 fixed-cadence C2 heartbeats
        │                                                     └── HASSH analyzer   (ssh.log)         🔑 SSH client fingerprint + cross-PCAP roll-up

STEP 3   DomainML   →  classify every extracted domain     XGBoost on 16 lexical features → TRUSTED / SUSPICIOUS / MALICIOUS

STEP 3b  DNSAnomaly →  upgrade tunneling zones in-place    📡 entropy + label-length + qpm thresholds

STEP 4   ReportWriter
   ├── on-disk      →  report.json + ip_profiles.csv + domain_intel.csv + summary.json
   ├── index_db     →  output/index.sqlite (jobs, ip_rows, ip_history, domain_rows)
   └── es_writer    →  honeypipe-ops-* daily indices (one doc per ip/url/domain/alert/zeek-row)
```

Stages parallelise where the I/O patterns make sense — Suricata and Zeek both read the PCAP from disk but write to different output dirs, so they don't contend. The intel merge needs both Zeek HTTP and the scapy raw scan, so it lives in step 2.

### Layered analyzers (what each one adds)

| Analyzer | Input | Output (lives on per-IP profile or per-domain row) | UI badge |
|---|---|---|---|
| **IPProfiler** | conn/http/dns/ssl/smtp/files + Suricata alerts | `behaviour_class`, `risk_score`, `direction`, GeoIP, services, ports, alert sigs | risk bar + behaviour pill |
| **BeaconDetector** | conn.log per (src,dst,port) | `beacon`, `beacon_interval_s`, `beacon_jitter_pct`, `beacon_packets`, `beacon_confidence`, `beacon_fft_peak` | 📡 amber/red |
| **HASSH analyzer** | ssh.log `hassh` column | `ssh_hassh`, `ssh_client`, `ssh_hassh_pcap_count`, `ssh_hassh_asn_count`, `ssh_hassh_known_bad`, `ssh_hassh_widespread` | 🔑 grey/amber/red |
| **DomainClassifier** | every extracted domain | `label`, `risk_score`, `confidence`, `flags` (DGA_CONSONANT_CLUSTER, etc.) | label badge |
| **DNSAnomaly** | dns.log queries per zone | upgrades `label`→MALICIOUS, appends `DNS_TUNNELING` flag + nested `dns_anomaly` stats block | 📡 red |
| **FileIntel** | Zeek files.log hashes | `vt_detections`, `vt_total_engines`, `malware_family`, `first_submission`, `intel_source` | 🦠 red / 📛 amber |
| **CloudIPFilter** | every IP | `cloud_provider`, `cloud_cidr`, `cloud_category`, `scanner_subnet_*` flags | drops infra noise |
| **ML feedback** | (out-of-pipeline; written by analyst UI clicks) | feeds retrain script — no per-PCAP output | ✓ / ⤴ chip on Domains tab |

### Throughput shape

The pipeline is **CPU-bound on Suricata + Zeek**. On a 16-core box, `main.py` spawns up to `cpu_count() - 2 = 14` worker processes (multiprocessing.Pool with `spawn` start method — `fork` deadlocks XGBoost's OpenMP threads). Typical observed rate: **1–2 PCAPs/second** for honeypot-sized captures (≤ 100 MB each). Larger captures dominate wall-clock.

The per-PCAP wall-clock cap is `pipeline.pcap_timeout` (default 180 s) in `config.yaml`. A stuck PCAP gets killed and the worker moves on.

---

## 5. Storage layout

HoneyPipe stores the **same data in three places** with different access patterns:

| Store | Path / index | Source of truth for | Read patterns |
|---|---|---|---|
| Disk | `output/<source>/<case>/pcaps/<job_id>/report.json` | the **canonical record** for a PCAP — everything else is derivable | dashboard "forensic" fallback, triage ZIP, backfill scripts |
| SQLite | `output/index.sqlite` (jobs, ip_rows, ip_history, domain_rows) | which jobs exist, per-IP history across PCAPs (TDP Phase-1), domain ML labels | `/api/jobs`, persistence-column joins |
| Elasticsearch | `honeypipe-ops-*` (operational) + `honeypipe-*` (forensic) | denormalised per-section docs for **dashboard tabs** | all `/api/ops/*` and `/api/day/*` endpoints |
| Auxiliary SQLite | `output/{file_intel,hassh_stats,ml_feedback}.sqlite` | enrichment caches + analyst feedback | analyzer modules + retrain script |

**Lose any one of the three** and the other two can keep the dashboard alive. The `es_backfill.py` and `file_intel_backfill.py` scripts let you rebuild ES from disk in 10–20 minutes per 1000 PCAPs.

### Why two ES index families

| Family | Purpose | Time axis | Filter style |
|---|---|---|---|
| `honeypipe-ops-*` | **Operational** tab — "what did we process on day X" | `parent_case` (processing day) | `terms: {job_id: [...]}` after job_id lookup |
| `honeypipe-*` | **Forensic** tab — free-text search across capture history | `@timestamp` (packet capture time) | `range: {@timestamp: [...]}` + multi-match |

These were added in successive phases (B → C → E) and intentionally store overlapping but not identical projections. The Operational family is what the user sees during day-to-day triage; the Forensic family is for cross-day IOC hunts.

### Index template inventory

```
elk/logstash/templates/
├── honeypipe-ops-30d-ilm.json    ILM policy — hot 7d / warm 23d / delete after 30d
├── honeypipe-ops-jobs.json       one doc per PCAP run with sums (alerts, ips, etc.)
├── honeypipe-ops-ips.json        one doc per (IP, PCAP) — includes beacon_* + ssh_hassh* fields
├── honeypipe-ops-domains.json    one doc per (domain, PCAP) — includes dns_anomaly nested object
├── honeypipe-ops-urls.json       one doc per (URL, PCAP)
├── honeypipe-ops-alerts.json     one doc per Suricata alert
├── honeypipe-ops-zeek.json       template for zeek-conn / zeek-dns / zeek-http / zeek-ssl / zeek-files
├── honeypipe-ips.json            forensic counterpart
├── honeypipe-domains.json        forensic counterpart
├── honeypipe-suricata.json       forensic counterpart
├── honeypipe-zeek.json           forensic counterpart
└── honeypipe-reports.json        report-summary blobs
```

All operational templates use `dynamic: "strict"` — unknown fields are rejected. Adding a new analyzer field requires updating the template + patching live indices (see how beacon_*, dns_anomaly, and ssh_hassh* were rolled out).

---

## 6. REST API surface — api.py

About 50 endpoints split into four families:

| Family | Example | Purpose | Backed by |
|---|---|---|---|
| Day-scoped operational | `/api/day/<DATE>/{ips,zeek,aggregate,triage.zip}` | "show me today's view" | ES first → disk fallback |
| Generic operational | `/api/ops/{jobs,threat_ips,urls,domains,alerts,zeek,summary}` | tabbed dashboard reads | `analyzer/es_ops.py` |
| Per-job | `/api/jobs`, `/api/jobs/<id>/{ips,domains,zeek}` | "what's in this PCAP" | SQLite + disk |
| Live signals | `/api/live` (SSE), `/api/upload`, `/api/health`, `/api/ml/*`, `/api/forensic/*` | uploads, streaming, ML feedback, free-text search | mixed |

### The "processing day vs capture day" filter

Honeypot PCAPs often replay **months-old** capture timestamps. The dashboard's date picker means "the day you ran the pipeline" — not the day the packets were on the wire. To make this work, `es_ops._range_filter` resolves the requested date range against the Jobs index (which has `parent_case = processing_day`), gets a list of `job_id`s, then queries the per-section indices with `terms: {job_id: [...]}`. Every operational endpoint goes through this helper, so the axis is consistent across all tabs.

---

## 7. Dashboard — templates/dashboard.html

A **single 5.5k-line file**, vanilla JavaScript, no build step. Eight tabs in the left sidebar:

| Tab | What it shows | Where the data comes from |
|---|---|---|
| Overview | Counts (IPs, suspicious domains, alerts, URLs), "All threat IPs" strip, behaviour breakdown, recent jobs | `/api/day/<DATE>/aggregate` |
| Threat IPs | Deduped per-IP rows (filtered for actual threats: Botnet C2, Brute Forcer, etc.) | `/api/day/<DATE>/ips` → client-side dedup + filters |
| IP Profiles | Raw per-(IP, PCAP) rows — every row gets a 📡 beacon badge and 🔑 HASSH badge when applicable | `/api/day/<DATE>/ips` |
| Domains | ML-classified domains with 👍/👎 active-learning buttons + DNS_TUNNELING flag | `/api/ops/domains` |
| URLs Extracted | Deduped URLs from zeek_http + raw payload scans | `/api/ops/urls` |
| Zeek Logs | Six sub-tabs (conn/dns/http/ssl/smtp/files); files filtered to named-file rows only, with 🦠/📛 IOC badges | `/api/day/<DATE>/zeek` |
| Reports & Downloads | Triage ZIP (4 deduped CSVs + README) | `/api/day/<DATE>/triage.zip` |
| Forensic | Free-text search across the whole capture history (any date range) | `/api/forensic/search` |
| PCAP Upload | Drag & drop a PCAP into the manual-case bucket | `/api/upload` |
| Logs / Settings | SSE pipeline log feed, API base URL config | `/api/live`, localStorage |

### Filters that compose

The Threat IPs page has independent filter buttons that all combine:

- **Risk band**: Medium ≥ 50 / High ≥ 65 / Critical ≥ 90 / All
- **🛡 Hide Noise IPs**: drops cloud/CDN/scanner-subnet/zero-signal/Benign-Unknown rows
- **🇮🇳 Hide India**: standalone country filter (with explicit "you may lose real attackers" warning)
- **🆕 New only vs last N days**: persistence-based — IPs not seen in the prior N processing days

### Badge system (what each emoji means)

| Badge | Meaning | Source |
|---|---|---|
| 🦠 red | File hash matched a known malware sample in VT/MISP | analyzer/file_intel.py |
| 📛 amber | Filename matches a known-malicious pattern but the hash didn't | client-side substring check |
| 📡 red/amber | Beacon (high/medium confidence) — fixed-cadence C2 heartbeat OR DNS tunneling | analyzer/{beacon_detector,dns_anomaly}.py |
| 🔑 grey/amber/red | SSH client fingerprint — recorded / widespread tool / known-bad blocklist | analyzer/hassh_analyzer.py |
| 🔁 amber | TDP Phase-1 repeat offender (≥ 6 PCAPs) | analyzer/index_db.py ip_history |
| 👍/👎 buttons | Active-learning feedback on a domain classification | analyzer/ml_feedback.py |
| ✓ / ⤴ chip | Domain already judged by an analyst | localStorage analyst ID + ml_feedback.sqlite |

---

## 8. ML pipeline — domain classifier

Trained once offline (`DNS_MODEL_TRANING/train_xgboost.py`), then fine-tuned continuously via the active-learning loop:

```
                Initial training
                ----------------
  Tranco top-1m + DGArchive + PhishTank + …
                       │
                       ▼  (16 lexical features per domain)
              XGBoost (multi:softprob)
                       │
                       ▼  pickle (joblib-wrapped dict)
         models/dns_xgboost_advanced_model_weighted.pkl
                       │
                       ▼  loaded at process start
              analyzer/domain_classifier.py
                       │
                       ▼  predict every domain in a PCAP
              report.json domain_intel rows
                       │
                       ▼  rendered in dashboard Domains tab
                                  │
                                  │   analyst clicks 👍 or 👎
                                  ▼
                       /api/ml/feedback  →  output/ml_feedback.sqlite
                                                      │
                                                      ▼   nightly cron
                                  scripts/retrain_domain_model.py
                                  - loads current model
                                  - features feedback rows
                                  - fine-tunes (feedback weight 5×)
                                  - --swap only if accuracy improved
                                                      │
                                                      ▼
                       new dns_xgboost_advanced_model_weighted.pkl
                                  (old kept as .prev)
```

### The 16 features (`FEATURE_NAMES`)

`length, digit_ratio, hyphen_count, dot_count, vowel_ratio, consonant_ratio, consecutive_digits, consecutive_consonants, starts_digit, ends_digit, has_ip_pattern, tld_length, subdomain_depth, entropy, has_suspicious_word, is_top1m`

Three output classes: `TRUSTED` (0) / `SUSPICIOUS` (1) / `MALICIOUS` (2) → `RISK_MAP` 0-30 / 30-65 / 65-100.

### Convergence metric

`/api/ml/stats` returns `model_accuracy = confirmed / total` — the fraction of feedback rows where the analyst agreed with the model's prediction. As the nightly retrain runs, this number should climb. When it's high and the feedback queue isn't moving, the loop has converged.

---

## 9. Threat-intel enrichment

| Module | External feed | Cache | Rate limit | Fail mode |
|---|---|---|---|---|
| file_intel.py | VirusTotal v3 API (or MISP REST) | `output/file_intel.sqlite` (forever) | token bucket, default 4/min · 500/day for free VT | no API key → no-op, returns empty dict |
| Suricata rules | suricata-update (ET Open + abuse.ch + OISF) | `suricata/update/` | network-only | rule pull fails → rollback to `suricata.rules.bak` |
| GeoIP | MaxMind GeoLite2-City.mmdb | local file | n/a | missing → country/city empty strings, pipeline continues |
| Cloud IP whitelist | public-cloud-provider-ip-ranges (~63k CIDRs) | bundled in repo | n/a | CIDR feed missing → falls back to ASN-keyword heuristic |

### Tracking-vs-blocking decisions

```
cloud_category in {trusted_infra, cloud, cdn, dns, bot, scanner, threat_intel, monitor, tor, public_sector}
                                          │
                                          ├── 🛡 toggle ON  → DROP from Threat IPs surface
                                          └── 🛡 toggle OFF → keep visible (audit mode)

cloud_category == attack_hosting (Hetzner, OVH, DigitalOcean, Linode, Vultr, Contabo, Leaseweb, …)
                                          │
                                          └── always visible — these are disproportionately abused by attackers
```

This decision is intentional and documented inline in `dashboard.html` (the toggle's tooltip lists every category that drops).

---

## 10. Persistence (TDP Phase-1)

`analyzer/index_db.py` maintains `output/index.sqlite` with an `ip_history` table that records every IP across every PCAP. Each new PCAP's ip_profile gets a `persistence` block stamped on the row:

```python
{
  "pcap_count":      47,           # how many PCAPs has this IP appeared in
  "days_active":     12,           # span between first_seen and last_seen
  "first_seen":      "2026-05-15T...",
  "last_seen":       "2026-06-01T...",
  "max_risk_score":  100,
  "is_repeat":       True,         # pcap_count >= 6 — TDP Phase-1 repeat-offender threshold
}
```

The dashboard renders this as a column in the Threat IPs table (`47 PCAPs · 12d`) with a 🔁 prefix for repeat offenders. Persistence is also an **independent signal** from risk score — an IP can be a confirmed Botnet C2 with `risk=100` AND be marked repeat, but persistence itself doesn't blend into the score.

---

## 11. Configuration knobs

Everything tunable lives in `config.yaml`. Key sections:

```yaml
suricata:        binary, rules path, timeout
zeek:            binary, use_wsl, workers, timeout
intel:           extract_{ips,domains,urls,base64,url_encoded}, private_ip_filter
ip_profiler:     geoip_db (auto-detect: project root / $HOME / /usr/share/GeoIP)
ml:              model_path, top1m_list
file_intel:      enabled, cache_path, max_per_pcap, virustotal.{api_key, rate_per_minute}, misp.*
hassh:           blocklist  (list of known-bad HASSH md5 strings)
ml_feedback:     cache_path  (defaults to output/ml_feedback.sqlite)
pipeline:        feature_timeout, pcap_timeout (default 180s per PCAP)
report:          formats: [json, txt, csv]
elasticsearch:   host, request_timeout, index_prefix, auth (api_key | username/password), TLS
index_db:        disable_writes  (single-store ES-only mode; default OFF — SQLite stays as safety net)
```

`config.py` validates everything with sane defaults. Missing keys don't crash the pipeline — they just disable the optional feature.

---

## 12. Operational scripts (the cron / one-off layer)

| Script | Purpose | When to run |
|---|---|---|
| `scripts/update_rules.sh` | refresh Suricata rules from ET Open + abuse.ch + OISF | nightly cron |
| `scripts/retrain_domain_model.py` | fine-tune the domain classifier on analyst feedback (5× weight) | nightly cron, after `--min-feedback 20` accumulates |
| `scripts/es_backfill.py` | re-publish every report.json to ES (after schema changes) | one-shot, after template/schema updates |
| `scripts/file_intel_backfill.py` | walk reports, run VT lookups on missing hashes | one-shot or daily-capped (free VT = 500/day) |
| `scripts/make_test_pcap.py` | generate a synthetic EICAR-over-HTTP PCAP for end-to-end testing | dev-only |
| `scripts/make_dns_tunnel_pcap.py` | generate a synthetic DNS-tunneling PCAP for analyzer validation | dev-only |

Each script is self-documenting in its header and supports `--dry-run`, atomic swap with rollback file, and lock-file guards against double-firing from cron.

---

## 13. Failure modes worth knowing about

| Failure | Symptom | Recovery |
|---|---|---|
| Elasticsearch down | dashboard shows "Loading…" then disk-fallback warning; data still served from `report.json` | `docker compose -f elk/docker-compose.elk.yml up -d` |
| SQLite write lock (worker crash) | brief pause, next PCAP proceeds | nothing — SQLite handles it |
| VT API quota exhausted | `file_intel.py` logs warning, continues with cache-only enrichment | wait for daily reset or upgrade the key |
| Suricata rule update validation fails | new rules NOT swapped in; previous rules stay live | check `suricata/update/last-test.log` for the parse error |
| Stable file `_id` collision | re-publish overwrites in place (intentional) | none — this is correct behaviour |
| Cross-version XGBoost pickle | retrain script auto-pads missing attributes (`device`, `feature_weights`) | none — handled in `scripts/retrain_domain_model.py` |
| 533 PCAPs queued, none have files | Zeek Files tab shows 0 — correct behaviour (filename filter is on) | drop a real malware PCAP or run `make_test_pcap.py` |

The whole system is designed **fail-soft**: any individual analyzer failing is logged at WARNING and the pipeline keeps going. The only fatal failures are missing core binaries (`zeek`, `suricata`).

---

## 14. Where to look first when something breaks

| Symptom | Look at |
|---|---|
| Dashboard shows wrong counts on a tab | which API endpoint is being hit (browser DevTools) → `/api/ops/*` vs `/api/day/<DATE>/*` → corresponding handler in `api.py` |
| New PCAP not picked up | `ps -ef | grep main.py` — is the watcher running? `cat /tmp/run_all.log` |
| Analyzer didn't run | grep for the module's startup log line in `/tmp/run_all.log` (e.g. "BeaconDetector:" or "DNSAnomaly:") |
| ES bulk write error | `analyzer/es_writer.py` logs at WARNING level; usually a mapping mismatch — patch the daily index then re-run |
| Active-learning chip doesn't appear | check `/api/ml/feedback` returns the row; analyst ID in `localStorage['honeypipe.analyst']` |
| Domain classified wrong | use 👍/👎; nightly retrain re-tunes; manually inspect with `python -c "from analyzer.domain_classifier import *; DomainClassifier({}, logging.getLogger()).classify('foo.com')"` |

---

## 15. What's NOT in this repo (and why)

- **No agent on the honeypot itself** — HoneyPipe is purely offline; you bring it the PCAPs.
- **No threat-intel sharing back to upstream feeds** — outputs stay local. Triage ZIPs are intentionally CSV so an analyst can paste into VT/MISP/Hybrid Analysis manually.
- **No alerting / paging integration** — by design. The dashboard is the surface; if you want Slack/PagerDuty alerts, layer them on `/api/ops/threat_ips?risk_min=90` polled on a cron.
- **No multi-tenant separation** — single-org install. The analyst ID in `localStorage` is just for attribution in the feedback table, not access control.

---

*This document is the architecture as of 2026-06-02. The roadmap items shipped so far are 1.1 (VT/MISP file hash), 1.3 (Suricata rule refresh + DPI tuning), 2.1 (beacon detection), 2.2 (DNS tunneling), 2.3 (HASSH), 3.2 (active learning). Subsequent items will be added as separate sections.*
