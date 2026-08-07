# HoneyPipe — ELK plumbing

Self-contained Elasticsearch + Logstash + Kibana stack that ingests
HoneyPipe's daily output and makes it searchable across any time range.

Nothing in `main.py` / `analyzer/` / `api.py` changes. Logstash tails
`./output/` read-only and ships events to ES; HoneyPipe itself doesn't
even know ELK exists.

## What gets indexed

| Source file (HoneyPipe writes it) | Indexed as |
|---|---|
| `output/**/suricata/eve.json`     | `honeypipe-suricata-YYYY.MM.DD`     |
| `output/**/zeek/conn.log`         | `honeypipe-zeek-conn-YYYY.MM.DD`    |
| `output/**/zeek/dns.log`          | `honeypipe-zeek-dns-YYYY.MM.DD`     |
| `output/**/zeek/http.log`         | `honeypipe-zeek-http-YYYY.MM.DD`    |
| `output/**/zeek/ssl.log`          | `honeypipe-zeek-ssl-YYYY.MM.DD`     |
| `output/**/zeek/files.log`        | `honeypipe-zeek-files-YYYY.MM.DD`   |
| `output/**/report.json` → split   | `honeypipe-ips-YYYY.MM.DD`<br>`honeypipe-domains-YYYY.MM.DD`<br>`honeypipe-reports-YYYY.MM.DD` |

Every doc carries `honeypipe_job` and `honeypipe_day` so you can join
across indices.

## Quick start

Two ways to bring the stack up. The script is the recommended path
because it doesn't depend on the docker-compose v1 / Python 3.8 bug
that breaks `docker-compose up` on this host.

### Option A: script (recommended)

```bash
# Stand up ES + Logstash + Kibana via plain `docker run` (no compose).
./elk/start-elk.sh

# Useful flags:
./elk/start-elk.sh --no-kibana   # ~500 MB RAM less
./elk/start-elk.sh --reset       # wipe volumes + start fresh
./elk/stop-elk.sh                # stop + remove containers, keep volumes
./elk/stop-elk.sh --purge        # also delete volumes + network
```

The script is idempotent — re-running it stops + recreates each
container cleanly. It also waits for ES to be healthy, then PUTs the
index templates before Logstash starts so daily indices are born with
the correct field mappings (`ip` type, `keyword`, `date`, …).

Prereqs:
- Docker daemon reachable as your user
  (`sudo usermod -aG docker $USER && newgrp docker`)
- ~2.5 GB free RAM (ES 1 GB heap + Logstash 512 MB + Kibana ~500 MB)

### Option B: docker compose

```bash
# Only works if you have docker compose v2 plugin (NOT the legacy
# `docker-compose` v1.25 — that has an InvalidURL bug on Python 3.8+).
docker compose -f docker-compose.elk.yml up -d
docker logs -f honeypipe-templates    # one-shot loader
docker logs -f honeypipe-logstash | grep -E "Successfully started|pipeline|opened"
```

### Verify

```bash
# After ~60s of warm-up:
curl -s 'http://localhost:9200/_cat/indices/honeypipe-*?v'
```

Kibana: <http://localhost:5601> → *Stack Management → Index Patterns →
Create* with pattern `honeypipe-*` and time field `@timestamp`. Then
Discover lets you do Lucene queries across all indices.

## Verify data is flowing

```bash
# Total doc count by index
curl -s 'http://localhost:9200/_cat/indices/honeypipe-*?v&s=index'

# Sample doc
curl -s 'http://localhost:9200/honeypipe-suricata-*/_search?size=1&pretty'

# Cross-index time-range query — e.g. last 15 days of high-risk IPs
curl -s 'http://localhost:9200/honeypipe-ips-*/_search?pretty' -H 'Content-Type: application/json' -d '{
  "size": 10,
  "query": {
    "bool": {
      "must": [
        { "range": { "@timestamp": { "gte": "now-15d/d" } } },
        { "range": { "risk_score": { "gte": 90 } } }
      ]
    }
  },
  "sort": [{ "risk_score": "desc" }]
}'
```

## Useful queries (Lucene)

| What | Query |
|---|---|
| All SSH traffic in last 24h | `dest_port:22 AND @timestamp:>now-24h` |
| Hetzner attackers | `cloud_provider:Hetzner AND risk_score:>=65` |
| Specific IP, all sources | `src_ip:185.220.101.45 OR dest_ip:185.220.101.45` |
| CIDR | `src_ip:[185.220.101.0 TO 185.220.101.255]` |
| Suricata C2 alerts | `event_type:alert AND alert.category:*c2*` |
| Brute force on this PCAP | `honeypipe_job:test_20260514_091122 AND behaviour_class:"Brute Forcer"` |

## Backfilling existing reports

Logstash auto-discovers any `report.json` / `eve.json` / `*.log`
already in `./output/` when it first starts. `start_position => "beginning"`
on every file input means the existing on-disk history is shipped on
first run. sincedb checkpoints (under the `logstash_data` volume)
prevent re-shipping on subsequent restarts.

If you ever need to force a re-index of everything:

```bash
docker compose -f docker-compose.elk.yml down
docker volume rm project_honeypot-v7_logstash_data
docker compose -f docker-compose.elk.yml up -d
```

## Disk usage / retention

Each index is one shard, zero replicas by default — sized for a single
host. Approximate footprint:

| Index | Per-PCAP rows | Per-day rows (100 PCAPs) | 30 days |
|---|---|---|---|
| `honeypipe-suricata-*` | 100-10k alerts | ~500k | ~15M |
| `honeypipe-zeek-conn-*` | 1k-100k flows | ~5M | ~150M |
| `honeypipe-ips-*` | 100-1k IPs | ~50k | ~1.5M |

To set up automatic deletion of old data:

```bash
# Delete indices older than 90 days
curl -X PUT 'http://localhost:9200/_ilm/policy/honeypipe-90d' -H 'Content-Type: application/json' -d '{
  "policy": {
    "phases": {
      "hot":    { "min_age": "0ms", "actions": {} },
      "delete": { "min_age": "90d", "actions": { "delete": {} } }
    }
  }
}'

# Attach the policy to all honeypipe-* indices via index template patch.
# (See Elastic docs on ILM for the full pattern.)
```

## Operational notes

- **Zeek log format**: Current configs parse Zeek's default TSV. For
  cleaner ingestion (and richer fields), switch Zeek to JSON output:
  add `redef LogAscii::use_json = T;` to a local Zeek script
  (`analyzer/zeek_scripts/json-logs.zeek`) and replace the `dissect`
  blocks in `20-zeek.conf` with `codec => json`. ~80% fewer lines.

- **Pipeline reload**: `config.reload.automatic: true` in
  `logstash.yml` means edits to `pipeline/*.conf` apply within ~10s —
  no container restart needed during config work.

- **Dead-letter queue**: events ES rejects (mapping conflict, etc.)
  land in `/usr/share/logstash/data/dead_letter_queue/`. Inspect with
  the snippet at the bottom of `99-output.conf`.

- **Resource ceiling**: ES heap = 1 GB, Logstash heap = 512 MB, Kibana
  = ~500 MB. Total ~2.5 GB resident. Raise `ES_JAVA_OPTS` /
  `LS_JAVA_OPTS` in `docker-compose.elk.yml` for larger PCAP volume.

- **Stop & start**: `docker compose -f docker-compose.elk.yml stop` /
  `start`. Data persists in named volumes (`es_data`, `logstash_data`).

## What's next

This is **Step 1** of three. Step 2 = the Forensic-mode toggle in the
HoneyPipe dashboard. Step 3 = `/api/forensic/search` endpoint that
proxies the dashboard's Lucene query into the indices above.
