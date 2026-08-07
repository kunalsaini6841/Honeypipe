# Running HoneyPipe v7 on Windows / localhost

The main `README.md` targets the Linux sensor deployment. This file covers
running the same code on a Windows workstation for local development and
demos.

## TL;DR

```powershell
.\start-windows.ps1
```

Dashboard: <http://localhost:5000>

---

## What was different on Windows

| Thing | Linux sensor | This machine | Why |
|---|---|---|---|
| virtualenv | `venv/` | `.venv-win/` | The original `venv/` was a **Linux** venv (`bin/`, `lib64/`, built under pyenv). It has no `Scripts\python.exe` and cannot run on Windows. It is gitignored, so a fresh clone won't have it either — build `.venv-win` per the steps below. |
| Suricata | `suricata` on PATH | `C:\Program Files\Suricata\suricata.exe` | The Windows installer does not add itself to PATH, so a bare `suricata` never resolves. |
| Zeek | `/opt/zeek/bin/zeek` | **disabled** | Zeek ships no native Windows build. The documented workaround is WSL, and `wsl -l -v` on this host reports *no installed distributions*. |
| Elasticsearch | `http://localhost:9200` | **disabled** (`host: ''`) | No Docker installed, so nothing listens on :9200. Pointing at a dead host makes every Forensic/Ops request burn the full 10s timeout. |
| `suricata.yaml` paths | absolute, developer-specific | **relative** (`./suricata/rules`, …) | Six absolute paths (log dir, mpm cache, rule path, classification / reference / threshold configs) pointed at a machine that isn't this one. They're now relative, which Suricata resolves against its working directory — the runner always spawns it from the project root, so this works on any host and on both platforms. Original saved as `suricata.yaml.linux-bak` (untracked). |

Everything else runs unchanged.

## First-time setup

Python 3.10 is required (the pins in `requirements.txt` are built for it).

```powershell
& "C:\Program Files\Python310\python.exe" -m venv .venv-win
.\.venv-win\Scripts\python.exe -m pip install --upgrade pip
.\.venv-win\Scripts\python.exe -m pip install -r requirements.txt
```

All 44 pinned packages have cp310 win_amd64 wheels — no compiler needed.

Suricata must be installed from `suricata.msi` (bundled), and Npcap from
`npcap.exe` (bundled, enable **WinPcap-compatible mode**). Verify:

```powershell
& "C:\Program Files\Suricata\suricata.exe" -V     # expect 7.0.8
& "C:\Program Files\Suricata\suricata.exe" -T -c .\suricata.yaml -l .\honeypipe_output
```

## Running

```powershell
.\start-windows.ps1              # API + dashboard + auto-ingest watcher
.\start-windows.ps1 -ApiOnly     # dashboard only (view existing reports)
.\start-windows.ps1 -Batch       # process pending PCAPs once, then exit
```

To analyse captures, drop them in a dated folder and the watcher picks them
up within one poll interval (20s, plus a 30s settle window):

```
PCAP_data\2026-08-08\your-capture.pcap
```

Reports land in `output\live\<date>\pcaps\<pcap>_<timestamp>\`.

## Known limitations of this configuration

These are environment gaps, not bugs — the pipeline degrades gracefully.

- **No Zeek logs.** `conn.log` / `dns.log` / `http.log` / `ssl.log` /
  `files.log` / `ssh.log` are all empty, so reports carry `zeek={}`. Downstream
  this means: no protocol-log IOC extraction (the scapy/dpkt raw-payload path
  still runs), no file-hash extraction, so the VirusTotal file-intel
  enrichment and the HASSH SSH-fingerprint analyzer have nothing to work on.
  IP profiling, Suricata alerts, domain extraction and the ML classifier are
  unaffected.
- **No Elasticsearch.** The dashboard's 🔎 Forensic and 🚀 Ops modes fall back
  to reading `report.json` off disk. All other pages work normally.
- **Suricata runs `local.rules` only** (~curated honeypot starter set). The
  bundled `suricata.rules` (~50k ET/Open signatures) was built for Suricata 8
  and will not parse on the installed 7.0.8, so it is commented out in
  `suricata.yaml`. To get the full ruleset, run `suricata-update -o
  ./suricata/rules` against your installed version and uncomment the line.

### Enabling the disabled pieces

Zeek:

```powershell
wsl --install -d Ubuntu-22.04       # elevated PowerShell, one reboot
# then inside Ubuntu, install zeek-lts per the comments in config.yaml
```
then set `zeek.enabled: true`, `use_wsl: true`, `wsl_distro: Ubuntu-22.04`,
`binary: zeek`.

Elasticsearch — install Docker Desktop, then:

```powershell
docker compose -f docker-compose.elk.yml up -d
```
and set `elasticsearch.host: 'http://localhost:9200'`.

## Secrets

API keys are read from the environment, never from `config.yaml`. To enable
the VirusTotal enrichment locally:

```powershell
Copy-Item .env.example .env
# then edit .env and fill in HONEYPIPE_VT_API_KEY
```

All keys are optional — without them the VT/MISP subsystems are clean no-ops
and everything else runs normally. See the "Secrets" section in README.md.
