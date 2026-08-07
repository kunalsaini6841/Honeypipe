# HoneyPipe v2 — Automated Honeypot PCAP Analysis Pipeline

HoneyPipe watches a directory for new `.pcap` / `.pcapng` files, runs each
one through **Suricata** (IDS alerts) and **Zeek** (protocol logs), pulls
out IOCs (domains, URLs, IPs, base64 blobs), scores each IP's behaviour
(port scanner / web scanner / C2 beacon / brute forcer / …), runs a
**RandomForest domain classifier** to flag suspicious domains, and writes
per-PCAP reports (`report.json`, `report.txt`, `ip_profiles.csv`,
`domain_intel.csv`). A Flask + HTML dashboard visualises everything and
lets you filter / download reports.

```
PCAP_data/*.pcap  ─▶  [Suricata + Zeek in parallel]
                      [Intel extractor + IP profiler]
                      [Domain ML classifier]
                      [Report writer]  ─▶  output/<pcap>_<ts>/...
                                          │
                                          ▼
                                   api.py  ─▶  dashboard (http://localhost:5000)
```

Tested on Ubuntu 22.04 / 24.04, Debian 12, Fedora 40 (any distro with
Python 3.10+ and Suricata/Zeek packages works).

> **On Windows?** This guide targets the Linux sensor deployment. For
> running locally on a Windows workstation, see
> **[WINDOWS_SETUP.md](WINDOWS_SETUP.md)** — one command, `.\start-windows.ps1`.

---

## 0. Secrets — read this first

**No API keys live in this repository.** `config.yaml` is tracked in git and
ships with every key field blank. Keys are read from the environment, seeded
from an untracked `.env` at the project root:

```bash
cp .env.example .env      # then fill in the values
```

| Variable | Used for |
|---|---|
| `HONEYPIPE_VT_API_KEY` | Single VirusTotal key — file-hash intel on Zeek `files.log` |
| `HONEYPIPE_VT_API_KEYS` | Comma-separated VT keys — IP reputation, run as parallel quota lanes |
| `HONEYPIPE_MISP_API_KEY` | MISP token (only when `file_intel.misp.enabled` is true) |

Every one is optional. With none set, the VirusTotal and MISP enrichment
subsystems become clean no-ops and the pipeline runs normally without
reputation data. Real environment variables always take precedence over
`.env`, so systemd and CI can inject secrets without a file existing.

Free VirusTotal key: <https://www.virustotal.com/gui/my-apikey> (public tier
is 4 requests/min, 500/day — **per key**).

---

## 1. Prerequisites

Python 3.10 or newer and the system packages below. The commands below
are for **Ubuntu / Debian**; Fedora / RHEL equivalents in the box after.

```bash
sudo apt update
sudo apt install -y \
    python3 python3-venv python3-pip \
    git curl gnupg \
    build-essential libpcap-dev \
    tcpdump
```

<details>
<summary>Fedora / RHEL equivalents</summary>

```bash
sudo dnf install -y python3 python3-virtualenv python3-pip \
    git curl gnupg2 gcc gcc-c++ make libpcap-devel tcpdump
```
</details>

---

## 2. Install Suricata

Ubuntu / Debian:

```bash
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt update
sudo apt install -y suricata
suricata -V     # expect "This is Suricata version 7.x RELEASE"
```

Fedora / RHEL:

```bash
sudo dnf install -y suricata
```

---

## 3. Install Zeek

Zeek is shipped via the OpenSUSE OBS repository for Ubuntu / Debian:

```bash
. /etc/os-release
echo "deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_${VERSION_ID}/ /" \
  | sudo tee /etc/apt/sources.list.d/security_zeek.list
curl -fsSL "https://download.opensuse.org/repositories/security:zeek/xUbuntu_${VERSION_ID}/Release.key" \
  | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null

sudo apt update
sudo apt install -y zeek-lts

# Make sure the zeek binary is on PATH for all shells
sudo ln -sf /opt/zeek/bin/zeek     /usr/local/bin/zeek
sudo ln -sf /opt/zeek/bin/zeek-cut /usr/local/bin/zeek-cut

zeek --version  # expect "zeek version 8.x"
```

Fedora / RHEL: the OBS repo has `xFedora_*` paths; see
<https://download.opensuse.org/repositories/security:/zeek/>.

---

## 4. Clone and set up the project

```bash
git clone <your-repo-url> honeypipe
cd honeypipe

python3 -m venv venv
source venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
```

---

## 5. Configure `config.yaml`

The repo ships with a working `config.yaml`. On Linux you should flip
the Zeek WSL toggle off and leave Suricata binary as `suricata` (found
on PATH).

Open `config.yaml` and set:

```yaml
suricata:
  enabled: true
  binary: suricata          # on PATH after step 2
  suricata_conf: ./suricata.yaml
  rules_dir: ./suricata/rules
  timeout: 300

zeek:
  enabled: true
  binary: zeek              # on PATH after step 3
  use_wsl: false            # IMPORTANT on Linux
  scripts: []
  timeout: 300
  workers: 3
```

Optional:
- `honeypot_ip: 192.168.x.y` — if set, the IP profiler tags traffic as
  INBOUND/OUTBOUND relative to this host.
- `ip_profiler.geoip_db: /path/to/GeoLite2-City.mmdb` — enables country /
  city / ASN enrichment. Get the free DB from MaxMind (registration
  required) and drop the `.mmdb` file into the project root or point at
  an absolute path.

The bundled `suricata.yaml` already has project-relative paths. If you
move the project directory, rewrite the absolute paths near the top of
`suricata.yaml` to match the new location.

### Suricata Rules

Two rule files are wired up in `suricata.yaml`:

| File | What it contains | Maintained by |
|---|---|---|
| `suricata/rules/local.rules` | Curated honeypot starter set: scan probes, common C2 ports, recon-tool User-Agents, web exploit patterns, Mozi-style shell-droppers, DGA / abused-TLD DNS heuristics, plaintext-credential detectors. SIDs `10000000–10999999`. | This repo — edit freely |
| `suricata/rules/suricata.rules` | ET/Open + community ruleset (~50 000 signatures). Ships built for Suricata 8 — **must be updated to match your installed Suricata version before first run**. | `suricata-update` |

If the dashboard's *Suricata Alerts* page shows only one signature for
every row, you're running with `local.rules` only and need to refresh
the vendor ruleset. Do this once after install:

```bash
# Install the updater (one-time; ships separately on most distros)
sudo apt install -y suricata-update     # or: pip install --user suricata-update

# Pull the latest ET/Open ruleset compatible with your installed Suricata
suricata-update update-sources
suricata-update -o ./suricata/rules

# Sanity-check the rules parse against your binary before running the pipeline
suricata -T -c ./suricata.yaml -S ./suricata/rules/suricata.rules
```

Re-run `suricata-update -o ./suricata/rules` weekly (or schedule it via
cron / Task Scheduler) so emerging-threat signatures stay current.

To add your own detections, edit `suricata/rules/local.rules` — pick a
SID in the `10xxxxxx` block, save, then re-run the pipeline (Suricata
re-reads rules on every PCAP run).

---

## 6. First run (one-shot test)

Drop any `.pcap` into `PCAP_data/` and run:

```bash
python main.py -v -j 1
```

Expected output per PCAP:

```
[Suricata] Running on test.pcap …
  │   Suricata: 12345 events, 56 alerts
[Zeek] Running on test.pcap …
  │   Zeek: conn.log → 4321 records
  │   Zeek: dns.log  → 234 records
[Intel] Extracting IOCs …
[IPProfiler] Profiled 150 routable IPs
[DomainML] Classifying 120 domains …
  └─ Reports → output/test_20260418_123456
```

`-j 1` forces serial processing (recommended for small hosts or when
Suricata's rule-compile cache is warming up). Use `-j 2` or higher for
parallel PCAP processing on beefier machines.

When it says `Watching: PCAP_data/`, press **Ctrl+C** to stop. Drop new
`.pcap` files into `PCAP_data/` while it's running and they'll be
processed automatically.

---

## 7. Launch the dashboard

In a **second terminal** (while `main.py` keeps running, or on its own):

```bash
cd honeypipe
source venv/bin/activate
python api.py
```

Open <http://localhost:5000> in a browser.

The dashboard auto-refreshes via Server-Sent Events as new reports
appear. Pages: Overview · PCAP Jobs · IP Profiles · Domains · Alerts ·
ML Model Report · Reports & Downloads · Live Logs · Settings.

---

## 8. Daily reports (optional, unattended)

A cron job can dump a daily aggregate ZIP every night:

```bash
crontab -e
```

Add (adjust paths):

```cron
55 23 * * *  curl -fsSL "http://127.0.0.1:5000/api/reports/daily.zip?date=$(date +\%F)" \
             -o "/home/$USER/honeypipe/daily_reports/honeypipe_$(date +\%F).zip"
```

Requires `api.py` to be running at that time (see systemd section below).

---

## 9. Run as systemd services (optional)

Ideal for a production honeypot sensor. Create two unit files.

`/etc/systemd/system/honeypipe-pipeline.service`

```ini
[Unit]
Description=HoneyPipe PCAP analysis pipeline
After=network.target

[Service]
User=honeypipe
WorkingDirectory=/opt/honeypipe
ExecStart=/opt/honeypipe/venv/bin/python /opt/honeypipe/main.py -j 1
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/honeypipe-api.service`

```ini
[Unit]
Description=HoneyPipe dashboard API
After=network.target honeypipe-pipeline.service

[Service]
User=honeypipe
WorkingDirectory=/opt/honeypipe
ExecStart=/opt/honeypipe/venv/bin/python /opt/honeypipe/api.py --host 0.0.0.0 --port 5000
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd -r -s /usr/sbin/nologin -d /opt/honeypipe honeypipe
sudo chown -R honeypipe:honeypipe /opt/honeypipe
sudo systemctl daemon-reload
sudo systemctl enable --now honeypipe-pipeline honeypipe-api
sudo systemctl status honeypipe-pipeline honeypipe-api
```

---

## Directory layout

```
honeypipe/
├── main.py                      # pipeline entry point
├── api.py                       # Flask API + dashboard host
├── config.py                    # config loader + schema validation
├── config.yaml                  # user-editable settings
├── suricata.yaml                # Suricata engine config (project-local)
├── train_domain_model.py        # train the RF domain classifier
├── requirements.txt
├── analyzer/
│   ├── suricata_runner.py       # spawns suricata
│   ├── zeek_runner.py           # spawns zeek (native Linux or WSL on Win)
│   ├── intel_extractor.py       # IOC extraction (scapy + zeek logs)
│   ├── ip_profiler.py           # per-IP behaviour classification
│   ├── domain_classifier.py     # RandomForest domain classifier
│   └── report_writer.py         # json / txt / csv report writer
├── models/
│   └── domain_rf.pkl            # pickled RandomForest model
├── PCAP_data/                   # drop .pcap files here (watched)
├── output/                      # per-job reports land here
├── suricata/rules/              # Suricata rules (local.rules + optional feeds)
└── templates/
    └── dashboard.html           # single-file Flask dashboard
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `suricata: command not found` | Repeat step 2, confirm `which suricata` returns a path. |
| `zeek: command not found` | Repeat step 3, the symlink into `/usr/local/bin` is important so login shells see it. |
| `Zeek exited 4294967295` with empty stderr | You're on Windows + WSL and multiple workers are racing. Run with `-j 1`. |
| `eve.json not found (no traffic matched rules?)` | Check that `suricata.yaml` has no absolute paths to nonexistent directories. Run `suricata -T -c suricata.yaml` to validate the config. |
| `scapy not installed — raw PCAP extraction skipped` | `pip install -r requirements.txt` inside your venv; make sure you activated the venv before installing. |
| Dashboard shows "API error" | `api.py` isn't running or isn't reachable at the URL in Settings. Default is `http://localhost:5000`. |
| `GeoLite2-City.mmdb not found — GeoIP disabled` | Optional. Download the free DB from MaxMind and place at the path set in `config.yaml`. |

---

## Updating Suricata rules (optional, richer alerts)

The repo ships with a minimal `local.rules` so the pipeline runs without
any internet. To pull a full Emerging Threats Open ruleset:

```bash
sudo suricata-update
sudo suricata-update list-sources
sudo suricata-update enable-source et/open
sudo suricata-update
sudo cp /var/lib/suricata/rules/suricata.rules ./suricata/rules/
# Edit suricata.yaml → rule-files: set to suricata.rules
```

Re-run `python main.py -v -j 1` — the alert count per PCAP should jump
from tens to thousands on honeypot traffic.

---

## Retraining the domain classifier (optional)

Requires the training extras (uncomment in `requirements.txt`, then
`pip install -r requirements.txt`):

```bash
python train_domain_model.py \
    --benign   data/tranco-top1m.csv \
    --malicious data/dga_domains.txt \
    --phishing  data/phishing_domains.txt
```

Feeds:
- Benign: <https://tranco-list.eu/>
- DGA: <https://dgarchive.caad.fkie.fraunhofer.de/>
- Phishing: <https://openphish.com/> or PhishTank

The script saves the model to `models/domain_rf.pkl` with embedded label
and feature-name metadata.

---

## License

Bring-your-own. Replace this line with your chosen license before public
distribution.
