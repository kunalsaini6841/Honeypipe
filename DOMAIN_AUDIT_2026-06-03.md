# Domain Classifier — Production Audit, 2026-06-03 batch

Reviewed every unique domain the model classified in yesterday's 819-PCAP run, with my human judgement for each. **The findings are uncomfortable. We have a real false-positive problem in production.**

## Numbers up front

| | Count |
|---|---|
| Domains rows stored (with PCAP duplication) | 1,286 |
| Unique domains | 74 |
| Stored labels — TRUSTED / SUSPICIOUS / MALICIOUS | 1,125 / 145 / 16 |
| **False positives I found** (model said bad, but actually legit) | **~26** |
| **Correctly caught threats** | **2** (`iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com` — WannaCry killswitch DGA; `load230713.ru` family) |
| Genuinely benign (model said TRUSTED, correctly) | many — google.com, github.com, cloudflare.com, etc. |
| False negatives | 0 confirmed (but limited visibility — we don't know what we missed) |

## The two issues, in plain language

### Issue 1 — Most of the stored labels are from the OLD v1 model

Yesterday's PCAP processing started in the morning. We swapped v1 → v2 at 16:48. So roughly the **first 500-600 PCAPs were classified by v1** (the broken one with TLD/brand leakage), and only the **last 200-300 PCAPs** had v2.

That's why the disk has weird stuff like `clients.l.google.com` labeled MALICIOUS at risk 100. **That's a v1 verdict, not v2.** v1 flagged it because:
- "clients" matched its `PHISHING_KEYWORDS` list
- The model learned the bad "suspicious-word" association

### Issue 2 — When I re-classify the same domains through v2 NOW, it's worse

This is the painful part. The v2 model we shipped yesterday has a **distribution-shift problem**.

We trained it on:
- 500K **Tranco top-1M** domains (huge popular sites like google.com, github.com)
- 32K **PhishTank** URLs (active phishing — long random subdomain.brand.tld patterns)
- 2K **URLhaus** (malware-hosting domains)

But production traffic on the honeypot is **none of those**. It's things like:
- `00065270f908ab15.4609.59-179-17-196.asertdnsresearch.com` (Arbor DNS scanner)
- `clients.l.google.com` (Google's edge for Chrome auto-update)
- `update.googleapis.com` (Google APIs)
- `e13678.dscb.akamaiedge.net` (Akamai CDN edge)
- `mail.rambhat.la` (some random personal mail server)
- `api.ipify.org` (legit "what's my IP" service)

**These don't appear in Tranco's top 500K.** And the v2 model learned: "if your character-n-grams don't match what I saw in Tranco, you're suspicious." So it flags legit Microsoft/Google/Akamai infrastructure as MALICIOUS at 100% confidence.

The test-set FPR of 0.14% I reported yesterday was on the SAME-distribution held-out test set. It does not transfer to honeypot reconnaissance traffic.

## Sample of the false positives (v2 right now)

| Domain | v2 says | Human says |
|---|---|---|
| `www.google.com` | MALICIOUS (100) | LEGIT |
| `www.microsoft.com` | MALICIOUS (100) | LEGIT |
| `www.baidu.com` | MALICIOUS (99) | LEGIT (Chinese search engine) |
| `api.ipify.org` | MALICIOUS (94) | LEGIT (IP-lookup service) |
| `e13678.dscb.akamaiedge.net` | MALICIOUS (100) | LEGIT (Akamai CDN) |
| `clients.l.google.com` | MALICIOUS (100) | LEGIT |
| `update.googleapis.com` | MALICIOUS (99) | LEGIT |
| `act.mysynology.net` | MALICIOUS (98) | LEGIT (Synology NAS activation) |
| `inanis.asertdnsresearch.com` | MALICIOUS (100) | LEGIT (DNS scanner) |
| `ws35-204-133-112.rcil.gov.in` | MALICIOUS (95) | LEGIT (Indian govt subdomain) |

That's a **lot** of high-confidence false positives.

## What v2 got RIGHT

| Domain | v2 says | Correct? |
|---|---|---|
| `iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com` | TRUSTED (14) on bare, MALICIOUS (100) on `www.` prefix | **partial** — the WannaCry killswitch domain, model is inconsistent |
| `mssqlok.load230713.ru` | MALICIOUS (100) | LIKELY CORRECT — `.ru` payload-server naming convention |
| `oast.live` payload subdomain | MALICIOUS (99) | CORRECT (Burp Collaborator exfil endpoint) |
| `google.com` (bare) | TRUSTED (5) | CORRECT |
| `github.com` | TRUSTED (5) | CORRECT |
| `cloudflare.com` | TRUSTED (5) | CORRECT |

So the bare/popular domains work, but anything that looks "unfamiliar" gets over-flagged.

## Why this happened (the lesson)

Yesterday's training metrics were measured on a held-out test set drawn from the **same distribution** as the training set. Test domains were also Tranco-style benign + PhishTank-style suspicious. The model nailed that distribution at 98.5% precision / 0.14% FPR — **legitimately**.

But honeypot traffic isn't that distribution. We never gave the model examples of:
- Microsoft/Google CDN subdomain patterns
- Synology / IoT device phone-home domains
- Akamai / Cloudflare edge naming
- Research scanner subdomains
- Govt / educational subdomains outside the top-1M

So when the model sees them, it has nothing to compare against in the "benign" mental model — and the char-n-grams that DON'T match Tranco patterns push it toward MALICIOUS.

This is a **classic distribution-shift failure**. The model isn't *wrong* — it correctly identifies "this domain doesn't look like Tranco's top-500K." But that's not the same thing as "this domain is malicious."

## What to do — 3 options

### Option A — Roll back to v1, accept its known problems

```bash
cd /home/adar/Desktop/project_honeypot-v7
cp models/dns_xgboost_advanced_model_weighted.pkl.v1-backup-20260603-164645 \
   models/dns_xgboost_advanced_model_weighted.pkl
pkill -f "venv.*main.py"
pkill -f "venv.*api.py"
sleep 3
python3 run_all.py
```

v1 has TLD-list leakage (flags every `.xyz` even when benign), but at least it doesn't flag `google.com` as malicious. For a honeypot triage workflow, **v1 might actually be less harmful**.

### Option B — Use the 👍/👎 feedback loop heavily for a week

Walk through the Domains tab in the dashboard, click 👍 on every false positive you see (this confirms the *human* says TRUSTED), and let the nightly retrain (`scripts/retrain_domain_model.py`) bake your corrections into the model. Each click is weighted 5×, so a few hundred corrections shift the model significantly.

This is the long-game fix and matches what the active-learning loop was designed for. But it's slow — needs a week of analyst attention.

### Option C — Retrain v2 with honeypot-style benign data

Add to the training corpus:
- Cisco Umbrella top-1M (different from Tranco — captures CDN subdomain patterns Tranco's web-rank doesn't see)
- Microsoft + Google + Akamai infrastructure domain lists (these are publicly published)
- Sampled real-world DNS logs from a clean network (to teach the model that "weird-looking subdomains can still be legit")

This is the proper fix but requires another training round (~30-60 min).

## My recommendation

**Roll back to v1 (Option A) now.** v1 has documented, predictable failures (.xyz over-flagging). v2 has unpredictable failures across legit Microsoft/Google/Akamai infrastructure, which is much worse for analyst trust. Then either:

- Use the 👍/👎 loop (Option B) for a week alongside v1 to gather correction data, OR
- Build a better training corpus (Option C) and try v3 next week.

## What I'd want the next training round to include

1. **Cisco Umbrella top-1M** — captures CDN/subdomain patterns Tranco misses
2. A **sampled Zeek dns.log** from a clean office network (~50K rows) — real benign DNS noise the honeypot would see
3. **MITRE ATT&CK known-malicious domain feeds** (mitreattack.io) — better DGA/C2 examples than PhishTank's phishing-only feed
4. **Calibrated probabilities** — wrap the final model in `CalibratedClassifierCV(method='isotonic')` so the risk-bands (0-30 / 30-65 / 65-100) actually mean what they say
5. **Hold out 5K real honeypot-traffic domains for the test set** — not Tranco/PhishTank — so the reported FPR reflects production reality

---

## Full data — every unique domain

```
domain                                                   STORED       V2 NOW       HUMAN       VERDICT
------------------------------------------------------------------------------------------------------------------------
```

The full table is at `/tmp/v2_audit_raw.txt` on the box. To regenerate at any time:

```bash
./venv/bin/python3 -c "
from analyzer.domain_classifier import DomainClassifier
import logging, json, urllib.request
clf = DomainClassifier({}, logging.getLogger('audit'))
data = json.loads(urllib.request.urlopen('http://localhost:5000/api/day/2026-06-03/aggregate').read())
unique = {(d.get('domain') or '').lower(): d for d in data.get('domain_intel', [])}
for name, d in sorted(unique.items()):
    r = clf.classify(name)
    print(f\"{name:<50}  stored={d.get('label'):<11}  v2={r['label']:<11} risk={r['risk_score']}\")
"
```

---

**Bottom line: yesterday's headline 'F1 0.9465, FPR 0.14%' was honest for the test set we built but doesn't transfer to honeypot traffic. The model needs either more training data (Option C) or a lot of analyst feedback (Option B). I'd roll back to v1 in the meantime.**
