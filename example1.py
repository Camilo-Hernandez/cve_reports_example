import csv
import os
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv

load_dotenv()  # reads .env next to where you run the script, if present

Json = dict[str, Any]

# Trend Vision One API is regional; use the host for your tenant's region:
#   US: api.xdr.trendmicro.com      EU: api.eu.xdr.trendmicro.com
#   JP: api.xdr.trendmicro.co.jp    SG: api.sg.xdr.trendmicro.com
#   AU: api.au.xdr.trendmicro.com   IN: api.in.xdr.trendmicro.com
#   MEA: api.mea.xdr.trendmicro.com
url_base = 'https://api.xdr.trendmicro.com'
url_path = '/v3.0/asrm/vulnerableDevices'
# Put V1_API_KEY=<api key> in a .env file, or set it per terminal:  $env:V1_API_KEY = '<api key>'
token = os.environ.get('V1_API_KEY', '')
if not token:
    raise SystemExit('Set the V1_API_KEY environment variable to your Vision One API key.')

MAX_ATTEMPTS = 5  # per page; the API returns occasional transient 5xx errors

# Max CSV rows to write (one row per device+CVE). 0 = no limit, export everything.
# Override without editing code: MAX_ROWS=0 in .env, or $env:MAX_ROWS = '0'
MAX_ROWS = int(os.environ.get('MAX_ROWS', '20'))

query_params = {
    'orderBy': 'deviceName asc',
    'top': '100',
    'cveDetectionStatus': 'affected'
}
headers = {
    'Authorization': 'Bearer ' + token,
    'TMV1-Filter': "cveAffectedComponentType eq 'OS'"
}

CSV_COLUMNS = [
    'deviceId', 'deviceName', 'ip', 'lastScannedDateTime', 'deviceCriticality',
    'cveId', 'cvssScore', 'eventRiskLevel', 'globalExploitActivityLevel',
    'exploitAttemptCount', 'mitigationStatus', 'affectedComponentType',
    'affectedComponents', 'remediationKbs', 'publishedDateTime',
    'firstSeenDateTime', 'lastDetectedDateTime',
]


def get_page(url: str, params: dict[str, str] | None) -> Json:
    """GET one page, retrying with backoff on 429/5xx and network errors."""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            r = requests.get(url, params=params, headers=headers, timeout=120)
        except requests.RequestException as e:
            error = f'network error: {e}'
        else:
            if r.status_code == 200:
                return r.json()
            error = f'API error {r.status_code}: {r.text}'
            if r.status_code != 429 and r.status_code < 500:
                raise SystemExit(error)  # 4xx (bad token, no role...) won't fix itself
        if attempt == MAX_ATTEMPTS:
            raise SystemExit(f'Giving up after {MAX_ATTEMPTS} attempts. Last {error}')
        wait = 5 * 2 ** (attempt - 1)  # 5, 10, 20, 40 s
        print(f'Attempt {attempt} failed ({error[:80]}); retrying in {wait}s')
        time.sleep(wait)
    raise AssertionError('unreachable')


def fetch_all_devices() -> Iterator[Json]:
    """Yield every device, following nextLink until the last page."""
    url: str | None = url_base + url_path
    params: dict[str, str] | None = query_params
    page = 0
    while url:
        page += 1
        print(f'Requesting page {page}...', flush=True)
        data = get_page(url, params)
        items: list[Json] = data.get('items', [])
        print(f'  page {page}: {len(items)} devices', flush=True)
        yield from items
        url, params = data.get('nextLink'), None  # nextLink already carries the query


def joined(values: list[str] | None) -> str:
    return '; '.join(values or [])


def device_rows(device: Json) -> Iterator[Json]:
    """One CSV row per CVE on the device (or a single row if it has none)."""
    base: Json = {
        'deviceId': device.get('id'),
        'deviceName': device.get('deviceName'),
        'ip': joined(device.get('ip')),
        'lastScannedDateTime': device.get('lastScannedDateTime'),
        'deviceCriticality': device.get('criticality'),
    }
    cves: list[Json] = device.get('cveRecords') or []
    if not cves:
        yield base
    for cve in cves:
        mitigation: Json = cve.get('mitigationOption') or {}
        windows: Json = mitigation.get('windowsRemediations') or {}
        kbs: list[Json] = windows.get('minimalKbs') or []
        yield {
            **base,
            'cveId': cve.get('id'),
            'cvssScore': cve.get('cvssScore'),
            'eventRiskLevel': cve.get('eventRiskLevel'),
            'globalExploitActivityLevel': cve.get('globalExploitActivityLevel'),
            'exploitAttemptCount': cve.get('exploitAttemptCount'),
            'mitigationStatus': cve.get('mitigationStatus'),
            'affectedComponentType': cve.get('affectedComponentType'),
            'affectedComponents': joined(cve.get('affectedComponents')),
            'remediationKbs': '; '.join(f"KB{kb['kbId']}" for kb in kbs if kb.get('kbId')),
            'publishedDateTime': cve.get('publishedDateTime'),
            'firstSeenDateTime': cve.get('firstSeenDateTime'),
            'lastDetectedDateTime': cve.get('lastDetectedDateTime'),
        }


output_dir = Path(__file__).parent / 'output'
output_dir.mkdir(exist_ok=True)
csv_path = output_dir / f'vulnerable_devices_{datetime.now():%Y%m%d_%H%M%S}.csv'
# Write to a .part file and rename at the end, so a failed run never leaves a CSV that looks complete
part_path = csv_path.with_suffix('.csv.part')

print(f'Fetching vulnerable devices from {url_base}{url_path}', flush=True)
print(f'Row limit: {MAX_ROWS or "none (all rows)"}', flush=True)
devices = rows = 0
# utf-8-sig so Excel opens accents correctly
with open(part_path, 'w', newline='', encoding='utf-8-sig') as f:
    writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for device in fetch_all_devices():
        devices += 1
        for row in device_rows(device):
            writer.writerow(row)
            rows += 1
            if rows == MAX_ROWS:
                break
        if rows == MAX_ROWS:
            print(f'Reached the {MAX_ROWS}-row limit; stopping (no more pages requested).', flush=True)
            break

part_path.replace(csv_path)
print(f'{devices} devices, {rows} rows -> {csv_path}')
