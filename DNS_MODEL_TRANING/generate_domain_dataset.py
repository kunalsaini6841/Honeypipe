"""
================================================================
HONEYPOT DOMAIN DATASET GENERATOR
================================================================
Target  : 100,000,000 records (10 crore)
Classes : benign | suspicious
Output  : data/domains_dataset.csv  (chunked, streaming write)
          data/domains_dataset_meta.json

Suspicious subtypes covered:
  1.  Typosquatting        (missing/extra/swapped/wrong char)
  2.  Homograph attack     (unicode lookalike chars)
  3.  Combo-squatting      (brand + keyword padding)
  4.  Subdomain takeover   (dangling CNAME patterns)
  5.  DGA                  (algorithmic random domains)
  6.  Phishing keyword     (login/verify/secure + brand)
  7.  IDN/Punycode         (xn-- encoded homographs)
  8.  URL padding          (long noise before real brand)
  9.  Wrong TLD            (brand.net vs brand.com)
  10. Bitsquatting         (single-bit-flip in ASCII)
  11. Soundsquatting       (phonetic lookalikes)
  12. Levelsquatting       (brand moved to sub/path)
  13. Combosquatting-dash  (pay-pal, g-oogle style)
  14. Numeric substitution (googl3, faceb00k)
  15. Fake TLD brand       (apple.com-update.net)

Usage:
  python generate_dataset.py                     # defaults
  python generate_dataset.py --total 10000000    # 10M for testing
  python generate_dataset.py --workers 8         # parallel workers
  python generate_dataset.py --chunk-size 500000 # rows per file chunk
================================================================
"""

import os, re, json, random, math, string, unicodedata
import argparse, time, hashlib
from datetime import datetime
from multiprocessing import Pool, cpu_count
from itertools import islice
import csv

# ── Output directory ──────────────────────────────────────────
os.makedirs("data", exist_ok=True)
OUTPUT_FILE   = "data/domains_dataset.csv"
META_FILE     = "data/domains_dataset_meta.json"
CHUNK_SIZE    = 500_000        # rows buffered before disk flush
TARGET_TOTAL  = 100_000_000   # 10 crore

# ── Class split ───────────────────────────────────────────────
BENIGN_RATIO     = 0.50   # 50M benign
SUSPICIOUS_RATIO = 0.50   # 50M suspicious

# ── Suspicious subtype distribution (must sum to 1.0) ─────────
SUBTYPE_DIST = {
    "typosquatting":       0.18,
    "homograph":           0.10,
    "combo_squatting":     0.10,
    "subdomain_takeover":  0.07,
    "dga":                 0.12,
    "phishing_keyword":    0.14,
    "idn_punycode":        0.05,
    "url_padding":         0.05,
    "wrong_tld":           0.06,
    "bitsquatting":        0.04,
    "soundsquatting":      0.04,
    "levelsquatting":      0.03,
    "dash_squatting":      0.01,
    "numeric_substitution":0.01,
}

# ─────────────────────────────────────────────────────────────
# SEED DATA
# ─────────────────────────────────────────────────────────────

BRANDS = [
    "google","youtube","facebook","instagram","twitter","amazon",
    "microsoft","apple","netflix","paypal","linkedin","reddit",
    "dropbox","github","spotify","adobe","salesforce","oracle",
    "zoom","slack","shopify","stripe","twilio","cloudflare",
    "coinbase","binance","kraken","chase","wellsfargo","citibank",
    "hsbc","barclays","santander","bankofamerica","usbank",
    "americanexpress","mastercard","visa","ebay","alibaba",
    "whatsapp","telegram","discord","tiktok","snapchat","pinterest",
    "tumblr","wordpress","blogger","medium","quora","stackoverflow",
    "yahoo","bing","duckduckgo","baidu","yandex","vk",
    "outlook","gmail","protonmail","icloud","office365","onedrive",
    "aws","azure","gcp","digitalocean","heroku","vercel",
    "godaddy","namecheap","bluehost","hostgator","siteground",
    "fedex","ups","dhl","usps","walmart","target","bestbuy",
    "steam","epicgames","roblox","twitch","youtube","hulu",
]

COMMON_WORDS = [
    "secure","login","verify","update","confirm","account","banking",
    "support","service","online","web","portal","my","your","client",
    "official","safe","protected","trusted","help","access","sign",
    "enter","member","user","profile","dashboard","admin","manage",
    "payment","invoice","billing","checkout","order","track","status",
    "news","info","blog","shop","store","buy","deal","offer","promo",
    "free","gift","prize","winner","claim","limited","urgent","alert",
    "notification","message","verify","reset","recover","unlock",
]

BENIGN_WORDS = [
    "tech","hub","studio","labs","io","app","api","dev","cloud",
    "digital","global","solutions","services","group","team","agency",
    "creative","media","design","consulting","software","systems",
    "network","data","analytics","platform","tools","enterprise",
    "open","pro","plus","max","next","new","smart","auto","easy",
    "fast","quick","simple","clean","bright","clear","true","real",
    "best","top","prime","elite","expert","master","core","base",
    "build","code","craft","forge","spark","flow","sync","link",
    "connect","share","learn","grow","reach","build","make","create",
]

LOW_RISK_TLDS  = [".com",".org",".net",".edu",".gov",".co.uk",".com.au",".ca",".de",".fr"]
HIGH_RISK_TLDS = [".xyz",".top",".pw",".cc",".ru",".tk",".ml",".ga",".cf",".gq",
                  ".cn",".su",".info",".biz",".ws",".link",".click",".download",
                  ".online",".site",".website",".live",".stream",".fun",".icu",
                  ".buzz",".vip",".club",".shop",".store",".tech",".space",".press"]

# Homograph character maps (visually similar unicode → latin)
HOMOGRAPH_MAP = {
    'a': ['а','ạ','ä','á','â','ã','å','ā','ă','ą'],   # Cyrillic а and latin variants
    'e': ['е','ë','é','è','ê','ě','ę','ē'],
    'o': ['о','ö','ó','ò','ô','õ','ø','ō'],
    'i': ['і','ï','í','ì','î','ī','ĭ'],
    'c': ['с','ċ','ć','č'],
    'p': ['р','ρ'],
    'x': ['х','χ'],
    'y': ['у','ý','ÿ'],
    'n': ['ñ','ń','ň'],
    's': ['ѕ','ś','š'],
    'u': ['ü','ú','ù','û','ū','ů'],
    'l': ['ĺ','ļ','ľ'],
    'g': ['ġ','ğ'],
    'r': ['ŕ','ř'],
    'z': ['ź','ž','ż'],
}

# Phonetic substitutions for soundsquatting
PHONETIC_MAP = {
    "ck":"k","ph":"f","gh":"g","qu":"kw","x":"ks",
    "ce":"se","ci":"si","oo":"u","ou":"ow","ie":"ee",
    "ae":"e","ai":"ay","tion":"shun","ture":"cher",
    "ture":"ture","ight":"ite","ould":"ood","ould":"uld",
}

# Bitsquat map: for each letter, give chars 1 bit away in ASCII
def bitsquat_chars(c):
    code = ord(c)
    candidates = []
    for bit in range(8):
        flipped = code ^ (1 << bit)
        if 32 < flipped < 127 and chr(flipped).isalpha():
            candidates.append(chr(flipped))
    return candidates or [c]

# ─────────────────────────────────────────────────────────────
# BENIGN DOMAIN GENERATORS
# ─────────────────────────────────────────────────────────────

def gen_benign_brand(rng):
    brand = rng.choice(BRANDS)
    suffix = rng.choice(["", "-" + rng.choice(BENIGN_WORDS), rng.choice(BENIGN_WORDS)])
    tld = rng.choice(LOW_RISK_TLDS)
    sub = rng.choice(["", "www.", "mail.", "cdn.", "api.", "static.", "assets."])
    return sub + brand + suffix + tld

def gen_benign_compound(rng):
    w1 = rng.choice(BENIGN_WORDS)
    w2 = rng.choice(BENIGN_WORDS)
    sep = rng.choice(["", "-"])
    tld = rng.choice(LOW_RISK_TLDS)
    return w1 + sep + w2 + tld

def gen_benign_acronym(rng):
    length = rng.randint(2, 5)
    name = "".join(rng.choices(string.ascii_lowercase, k=length))
    tld = rng.choice(LOW_RISK_TLDS)
    return name + tld

def gen_benign_realistic(rng):
    patterns = [gen_benign_brand, gen_benign_compound, gen_benign_acronym]
    weights  = [0.50, 0.35, 0.15]
    fn = rng.choices(patterns, weights=weights)[0]
    return fn(rng)

# ─────────────────────────────────────────────────────────────
# SUSPICIOUS DOMAIN GENERATORS
# ─────────────────────────────────────────────────────────────

def gen_typosquatting(brand, rng):
    ops = ["missing","extra","swap","replace","double","transposition","insert"]
    op  = rng.choice(ops)
    s   = brand
    if len(s) < 2:
        return s + rng.choice(HIGH_RISK_TLDS)

    if op == "missing" and len(s) > 2:
        idx = rng.randint(1, len(s)-1)
        s   = s[:idx] + s[idx+1:]
    elif op == "extra":
        idx = rng.randint(0, len(s))
        s   = s[:idx] + rng.choice(string.ascii_lowercase) + s[idx:]
    elif op == "swap" and len(s) > 1:
        idx = rng.randint(0, len(s)-2)
        sl  = list(s); sl[idx], sl[idx+1] = sl[idx+1], sl[idx]
        s   = "".join(sl)
    elif op == "replace" and len(s) > 0:
        idx = rng.randint(0, len(s)-1)
        s   = s[:idx] + rng.choice(string.ascii_lowercase) + s[idx+1:]
    elif op == "double" and len(s) > 0:
        idx = rng.randint(0, len(s)-1)
        s   = s[:idx] + s[idx] + s[idx:]
    elif op == "transposition" and len(s) > 2:
        idx = rng.randint(0, len(s)-2)
        sl  = list(s); sl[idx], sl[idx+1] = sl[idx+1], sl[idx]
        s   = "".join(sl)
    elif op == "insert":
        keyboard_neighbors = {
            'a':'sqwz','b':'vghn','c':'xdfv','d':'serf','e':'wrsdf',
            'f':'dcvgr','g':'fvbht','h':'gbnyt','i':'ujok','j':'hukim',
            'k':'jilom','l':'kop','m':'njk','n':'bmhj','o':'ipkl',
            'p':'ol','q':'wa','r':'etdf','s':'awedz','t':'rygh',
            'u':'yhji','v':'cfgb','w':'qase','x':'zsdc','y':'tghu',
            'z':'asx',
        }
        idx = rng.randint(0, len(s)-1)
        c   = s[idx]
        neighbors = keyboard_neighbors.get(c, string.ascii_lowercase)
        s   = s[:idx] + rng.choice(neighbors) + s[idx:]

    tld = rng.choice(HIGH_RISK_TLDS)
    sub = rng.choice(["","www.","secure.","login."])
    return sub + s + tld


def gen_homograph(brand, rng):
    result = []
    changed = False
    for ch in brand:
        if ch in HOMOGRAPH_MAP and rng.random() < 0.4:
            result.append(rng.choice(HOMOGRAPH_MAP[ch]))
            changed = True
        else:
            result.append(ch)
    if not changed and brand:
        idx = rng.randint(0, len(brand)-1)
        if brand[idx] in HOMOGRAPH_MAP:
            result[idx] = rng.choice(HOMOGRAPH_MAP[brand[idx]])
    domain = "".join(result)
    tld = rng.choice(HIGH_RISK_TLDS + LOW_RISK_TLDS[:2])
    return domain + tld


def gen_idn_punycode(brand, rng):
    homograph = gen_homograph(brand, rng).split(".")[0]
    try:
        encoded = homograph.encode("idna").decode("ascii")
    except Exception:
        encoded = "xn--" + brand + "fake"
    tld = rng.choice(HIGH_RISK_TLDS)
    return encoded + tld


def gen_combo_squatting(brand, rng):
    kw   = rng.choice(COMMON_WORDS)
    pos  = rng.choice(["prefix","suffix"])
    sep  = rng.choice(["","-"])
    tld  = rng.choice(HIGH_RISK_TLDS)
    sub  = rng.choice(["","www.","secure.","account.","my."])
    if pos == "prefix":
        domain = kw + sep + brand
    else:
        domain = brand + sep + kw
    return sub + domain + tld


def gen_subdomain_takeover(brand, rng):
    dangling = rng.choice([
        "staging","dev","test","beta","old","legacy","demo","sandbox",
        "mail","smtp","ftp","api","cdn","assets","media","img","files",
        "portal","admin","internal","corp","vpn","remote","help","docs",
    ])
    legitimate_tld = rng.choice(LOW_RISK_TLDS)
    return dangling + "." + brand + legitimate_tld


def gen_dga(rng):
    algos = ["conficker","kraken","locky","emotet","dridex","necurs","mirai"]
    algo  = rng.choice(algos)
    tlds  = [".com",".net",".org",".biz",".info",".cc",".pw",".xyz",".ru"]
    tld   = rng.choice(tlds)

    if algo == "conficker":
        length = rng.randint(8, 16)
        return "".join(rng.choices(string.ascii_lowercase, k=length)) + tld
    elif algo == "kraken":
        length = rng.randint(6, 14)
        return "".join(rng.choices(string.ascii_lowercase + string.digits, k=length)) + tld
    elif algo == "locky":
        length = rng.randint(10, 22)
        return "".join(rng.choices(string.ascii_lowercase, k=length)) + tld
    elif algo == "emotet":
        length = rng.randint(12, 20)
        chars  = string.ascii_lowercase + "0123456789"
        return "".join(rng.choices(chars, k=length)) + tld
    elif algo == "dridex":
        length = rng.randint(8, 14)
        return "".join(rng.choices(string.ascii_lowercase, k=length)) + rng.choice([".net",".com",".biz"])
    elif algo == "necurs":
        length = rng.randint(15, 24)
        return "".join(rng.choices(string.ascii_lowercase, k=length)) + tld
    else:  # mirai
        length = rng.randint(6, 10)
        return "".join(rng.choices(string.digits + string.ascii_lowercase, k=length)) + tld


def gen_phishing_keyword(brand, rng):
    kw   = rng.choice(COMMON_WORDS)
    tld  = rng.choice(HIGH_RISK_TLDS)
    patterns = [
        f"{brand}-{kw}{tld}",
        f"{kw}-{brand}{tld}",
        f"{brand}.{kw}{tld}",
        f"{kw}.{brand}{tld}",
        f"{brand}{kw}{tld}",
        f"secure-{brand}-{kw}{tld}",
        f"{kw}{brand}verify{tld}",
        f"www.{brand}-{kw}{tld}",
        f"login.{brand}-{kw}{tld}",
        f"{brand}-account-{kw}{tld}",
    ]
    return rng.choice(patterns)


def gen_url_padding(brand, rng):
    noise_len = rng.randint(8, 20)
    noise     = "".join(rng.choices(string.ascii_lowercase + string.digits, k=noise_len))
    tld       = rng.choice(HIGH_RISK_TLDS)
    patterns  = [
        f"{noise}-{brand}{tld}",
        f"{brand}-{noise}{tld}",
        f"{noise}.{brand}{tld}",
        f"www.{noise}-{brand}{tld}",
    ]
    return rng.choice(patterns)


def gen_wrong_tld(brand, rng):
    wrong_tlds = [t for t in HIGH_RISK_TLDS if t not in LOW_RISK_TLDS]
    tld = rng.choice(wrong_tlds)
    sub = rng.choice(["","www.","secure."])
    return sub + brand + tld


def gen_bitsquatting(brand, rng):
    if not brand:
        return brand + rng.choice(HIGH_RISK_TLDS)
    idx    = rng.randint(0, len(brand)-1)
    sl     = list(brand)
    alts   = bitsquat_chars(brand[idx])
    sl[idx] = rng.choice(alts)
    domain  = "".join(sl)
    tld     = rng.choice(HIGH_RISK_TLDS + LOW_RISK_TLDS[:3])
    return domain + tld


def gen_soundsquatting(brand, rng):
    result = brand
    for src, dst in PHONETIC_MAP.items():
        if src in result and rng.random() < 0.5:
            result = result.replace(src, dst, 1)
            break
    if result == brand and brand:
        vowels = "aeiou"
        for i, c in enumerate(brand):
            if c in vowels:
                other_vowels = [v for v in vowels if v != c]
                result = brand[:i] + rng.choice(other_vowels) + brand[i+1:]
                break
    tld = rng.choice(HIGH_RISK_TLDS)
    return result + tld


def gen_levelsquatting(brand, rng):
    tld = rng.choice(LOW_RISK_TLDS)
    legit_domain = rng.choice([b + t for b in ["google","microsoft","apple","paypal"] for t in [".com"]])
    patterns = [
        f"{brand}.{legit_domain.split('.')[0]}{tld}",
        f"{legit_domain.split('.')[0]}.{brand}{tld}",
        f"{brand}-{legit_domain.split('.')[0]}{tld}",
        f"www.{brand}.{legit_domain.split('.')[0]}{tld}",
    ]
    return rng.choice(patterns)


def gen_dash_squatting(brand, rng):
    if len(brand) < 3:
        return brand + rng.choice(HIGH_RISK_TLDS)
    idx    = rng.randint(1, len(brand)-1)
    domain = brand[:idx] + "-" + brand[idx:]
    kw     = rng.choice(COMMON_WORDS)
    tld    = rng.choice(HIGH_RISK_TLDS)
    return rng.choice([domain, domain + "-" + kw]) + tld


def gen_numeric_substitution(brand, rng):
    num_map = {'o':'0','l':'1','i':'1','e':'3','a':'4','s':'5','b':'8','g':'9'}
    result  = list(brand)
    changed = False
    for i, c in enumerate(result):
        if c in num_map and rng.random() < 0.5:
            result[i] = num_map[c]
            changed   = True
    if not changed:
        for i, c in enumerate(result):
            if c in num_map:
                result[i] = num_map[c]
                break
    tld = rng.choice(HIGH_RISK_TLDS)
    return "".join(result) + tld


# ─────────────────────────────────────────────────────────────
# ROW GENERATOR
# ─────────────────────────────────────────────────────────────

SUBTYPE_GENERATORS = {
    "typosquatting":        lambda b,r: gen_typosquatting(b, r),
    "homograph":            lambda b,r: gen_homograph(b, r),
    "combo_squatting":      lambda b,r: gen_combo_squatting(b, r),
    "subdomain_takeover":   lambda b,r: gen_subdomain_takeover(b, r),
    "dga":                  lambda b,r: gen_dga(r),
    "phishing_keyword":     lambda b,r: gen_phishing_keyword(b, r),
    "idn_punycode":         lambda b,r: gen_idn_punycode(b, r),
    "url_padding":          lambda b,r: gen_url_padding(b, r),
    "wrong_tld":            lambda b,r: gen_wrong_tld(b, r),
    "bitsquatting":         lambda b,r: gen_bitsquatting(b, r),
    "soundsquatting":       lambda b,r: gen_soundsquatting(b, r),
    "levelsquatting":       lambda b,r: gen_levelsquatting(b, r),
    "dash_squatting":       lambda b,r: gen_dash_squatting(b, r),
    "numeric_substitution": lambda b,r: gen_numeric_substitution(b, r),
}

SUBTYPE_NAMES  = list(SUBTYPE_DIST.keys())
SUBTYPE_WEIGHTS= [SUBTYPE_DIST[k] for k in SUBTYPE_NAMES]


def generate_chunk(args):
    """
    Generate a chunk of rows. Called by each worker process.
    Returns list of [domain, label, subtype] rows.
    """
    chunk_id, chunk_size, seed = args
    rng    = random.Random(seed)
    rows   = []
    n_ben  = int(chunk_size * BENIGN_RATIO)
    n_sus  = chunk_size - n_ben

    # Benign rows
    for _ in range(n_ben):
        domain = gen_benign_realistic(rng)
        rows.append([domain.lower(), "benign", "benign"])

    # Suspicious rows
    for _ in range(n_sus):
        subtype = rng.choices(SUBTYPE_NAMES, weights=SUBTYPE_WEIGHTS, k=1)[0]
        brand   = rng.choice(BRANDS)
        try:
            domain = SUBTYPE_GENERATORS[subtype](brand, rng)
        except Exception:
            domain = gen_typosquatting(brand, rng)
        # Sanitise: strip whitespace, lowercase, truncate
        domain = domain.strip().lower()[:253]
        rows.append([domain, "suspicious", subtype])

    rng.shuffle(rows)
    return rows


# ─────────────────────────────────────────────────────────────
# MAIN GENERATOR
# ─────────────────────────────────────────────────────────────

def generate_dataset(total=TARGET_TOTAL, chunk_size=CHUNK_SIZE, n_workers=None):
    if n_workers is None:
        n_workers = max(1, cpu_count() - 1)

    n_chunks      = math.ceil(total / chunk_size)
    actual_total  = 0
    label_counts  = {"benign": 0, "suspicious": 0}
    subtype_counts= {k: 0 for k in SUBTYPE_NAMES}
    subtype_counts["benign"] = 0

    print(f"""
{'='*60}
  DOMAIN DATASET GENERATOR
  Target   : {total:,} rows
  Classes  : benign / suspicious (50/50)
  Subtypes : {len(SUBTYPE_NAMES)} suspicious attack types
  Workers  : {n_workers}
  Chunk sz : {chunk_size:,}
  Chunks   : {n_chunks}
  Output   : {OUTPUT_FILE}
{'='*60}
""")

    start = time.time()

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["domain", "label", "subtype"])

        # Build args: (chunk_id, size, random_seed)
        chunk_args = []
        remaining  = total
        for i in range(n_chunks):
            sz = min(chunk_size, remaining)
            chunk_args.append((i, sz, random.randint(0, 2**32)))
            remaining -= sz
            if remaining <= 0:
                break

        with Pool(processes=n_workers) as pool:
            for chunk_id, rows in enumerate(pool.imap(generate_chunk, chunk_args, chunksize=1)):
                writer.writerows(rows)
                actual_total += len(rows)

                for row in rows:
                    label_counts[row[1]] = label_counts.get(row[1], 0) + 1
                    subtype_counts[row[2]] = subtype_counts.get(row[2], 0) + 1

                elapsed  = time.time() - start
                rate     = actual_total / elapsed
                eta      = (total - actual_total) / rate if rate > 0 else 0
                pct      = actual_total / total * 100

                print(
                    f"  [{pct:5.1f}%]  {actual_total:>12,} rows"
                    f"  |  {rate:,.0f} rows/sec"
                    f"  |  ETA {eta/60:.1f}m",
                    end="\r"
                )

    elapsed = time.time() - start
    print(f"\n\n[✓] Done in {elapsed/60:.1f} min  →  {OUTPUT_FILE}")
    print(f"    Total rows : {actual_total:,}")
    print(f"    Rate       : {actual_total/elapsed:,.0f} rows/sec")
    print(f"\n    Label distribution:")
    for label, count in sorted(label_counts.items()):
        pct = count / actual_total * 100
        print(f"      {label:<15} {count:>12,}  ({pct:.1f}%)")
    print(f"\n    Suspicious subtype breakdown:")
    for st, count in sorted(subtype_counts.items(), key=lambda x: -x[1]):
        if st == "benign":
            continue
        pct = count / actual_total * 100
        print(f"      {st:<25} {count:>10,}  ({pct:.1f}%)")

    # Save metadata
    meta = {
        "generated_at":    datetime.utcnow().isoformat(),
        "total_rows":      actual_total,
        "output_file":     OUTPUT_FILE,
        "label_counts":    label_counts,
        "subtype_counts":  subtype_counts,
        "classes":         ["benign", "suspicious"],
        "subtypes":        SUBTYPE_NAMES,
        "benign_ratio":    BENIGN_RATIO,
        "suspicious_ratio":SUSPICIOUS_RATIO,
        "subtype_dist":    SUBTYPE_DIST,
        "generation_time_sec": elapsed,
    }
    with open(META_FILE, "w") as f:
        json.dump(meta, f, indent=2)
    print(f"\n[✓] Metadata saved → {META_FILE}")

    return meta


# ─────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Honeypot domain dataset generator")
    parser.add_argument("--total",      type=int, default=TARGET_TOTAL,
                        help=f"Total rows to generate (default: {TARGET_TOTAL:,})")
    parser.add_argument("--chunk-size", type=int, default=CHUNK_SIZE,
                        help=f"Rows per chunk (default: {CHUNK_SIZE:,})")
    parser.add_argument("--workers",    type=int, default=None,
                        help="Parallel workers (default: cpu_count-1)")
    parser.add_argument("--test",       action="store_true",
                        help="Quick test: generate 100,000 rows only")
    args = parser.parse_args()

    if args.test:
        print("[!] TEST MODE — generating 100,000 rows")
        generate_dataset(total=100_000, chunk_size=10_000, n_workers=2)
    else:
        generate_dataset(
            total      = args.total,
            chunk_size = args.chunk_size,
            n_workers  = args.workers,
        )