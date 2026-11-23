"""Step 1: download the three sources into data/raw/.

Run from the project root: uv run python pipeline/download.py

A file that is already somewhere under data/raw/ is skipped, so this can be run again.
NVD and KEV change every day at the same address: delete their files to take a new copy.
"""
import datetime
import urllib.error
import urllib.request
from pathlib import Path

raw = Path("data/raw")
have = {path.name for path in raw.rglob("*") if path.is_file()}
today = datetime.date.today()

# KEV: one CSV. NVD: one JSON file per year of CVE number. EPSS: one CSV per day.
files = [("kev", "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv")]
for year in range(2002, today.year + 1):
    files.append(("nvd", f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"))
day = datetime.date(2024, 1, 1)
while day <= today:
    files.append(("epss", f"https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"))
    day += datetime.timedelta(days=1)

for source, url in files:
    name = url.rsplit("/", 1)[1]
    if name in have:
        continue
    request = urllib.request.Request(url, headers={"User-Agent": "cyberaware-course-project"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            content = response.read()
    except urllib.error.HTTPError as error:
        if source != "epss" or error.code not in (403, 404):
            raise
        print("no EPSS file for this day:", name)  # the publisher skipped a few days
        continue
    (raw / source).mkdir(parents=True, exist_ok=True)
    (raw / source / name).write_bytes(content)
    print("downloaded", name)
