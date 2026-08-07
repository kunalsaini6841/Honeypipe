import requests
import time
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from queue import Queue
from openpyxl import Workbook, load_workbook
from openpyxl.utils import get_column_letter

# Key comes from the environment, never from source. Set it in an
# untracked .env at the project root (see .env.example) or export it:
#   HONEYPIPE_VT_API_KEY=<your VirusTotal key>
from config import load_dotenv

load_dotenv()
API_KEY = os.environ.get('HONEYPIPE_VT_API_KEY', '').strip()

if not API_KEY:
    raise SystemExit(
        'HONEYPIPE_VT_API_KEY is not set — this script needs a VirusTotal '
        'API key.\nCopy .env.example to .env and fill it in, or export the '
        'variable in your shell.'
    )

MAX_REQUESTS_PER_MIN = 4
THREADS = 4
DELAY = 60

def get_vt_ip_score(ip, results_queue, retries=3):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": API_KEY}

    try:
        response = requests.get(url, headers=headers)

        if response.status_code == 200:
            data = response.json()
            attributes = data.get("data", {}).get("attributes", {})

            stats = attributes.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)

            country = attributes.get("country", "Unknown")
            as_owner = attributes.get("as_owner", "Unknown")

            results_queue.put((ip, malicious, suspicious, country, as_owner, 'OK'))

            print(f"✅ {ip} → Malicious: {malicious}, Suspicious: {suspicious}, Country: {country}")

        elif response.status_code == 404:
            results_queue.put((ip, 'Not Found', '-', '-', '-', 'Not Found'))
            print(f"❓ {ip} → Not Found")

        elif response.status_code == 429 and retries > 0:
            print("⚠️ Rate limit hit. Waiting 60s...")
            time.sleep(60)
            get_vt_ip_score(ip, results_queue, retries - 1)

        else:
            results_queue.put((ip, 'Error', '-', '-', '-', response.status_code))
            print(f"❌ {ip} → Error: {response.status_code}")

    except Exception as e:
        results_queue.put((ip, 'Exception', '-', '-', '-', str(e)))
        print(f"💥 {ip} → Exception: {str(e)}")


def load_done_ips(output_file):
    if not os.path.exists(output_file):
        return set()
    wb = load_workbook(output_file)
    sheet = wb.active
    return {row[0].value for row in sheet.iter_rows(min_row=2) if row[0].value}


def save_results_to_excel(results_queue, output_file):
    if os.path.exists(output_file):
        wb = load_workbook(output_file)
        ws = wb.active
    else:
        wb = Workbook()
        ws = wb.active
        ws.append(['IP', 'Malicious', 'Suspicious', 'Country', 'ASN Owner', 'Status'])

    while not results_queue.empty():
        ws.append(results_queue.get())

    for col in ws.columns:
        max_length = max(len(str(cell.value)) if cell.value else 0 for cell in col)
        ws.column_dimensions[get_column_letter(col[0].column)].width = max_length + 2

    wb.save(output_file)


def main(input_file='ips.txt', output_file='IP_vt_scores.xlsx'):
    with open(input_file, 'r') as f:
        all_ips = [line.strip() for line in f if line.strip()]

    done_ips = load_done_ips(output_file)
    ips_to_process = [ip for ip in all_ips if ip not in done_ips]

    print(f"🔍 Total IPs: {len(all_ips)} | Done: {len(done_ips)} | To check: {len(ips_to_process)}")

    results = Queue()
    i = 0

    while i < len(ips_to_process):
        batch = ips_to_process[i:i + MAX_REQUESTS_PER_MIN]

        with ThreadPoolExecutor(max_workers=THREADS) as executor:
            futures = [executor.submit(get_vt_ip_score, ip, results) for ip in batch]
            for _ in as_completed(futures):
                pass

        save_results_to_excel(results, output_file)

        i += MAX_REQUESTS_PER_MIN

        if i < len(ips_to_process):
            print(f"⏳ Processed {i}/{len(ips_to_process)} — waiting {DELAY}s...")
            time.sleep(DELAY)

    print("🎉 Done! Results saved to", output_file)


if __name__ == "__main__":
    main()
