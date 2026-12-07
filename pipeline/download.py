"""Step 1: download the three sources from their publishers into <data folder>/raw/.

`manage.py setup --mode refresh` runs this in a new working folder, data/snapshots/<id>/.
Run by hand (uv run python pipeline/download.py) it uses data/, or CYBERAWARE_DATA_DIR.

NVD and KEV change every day at the same address, so they are downloaded again on every run,
even when a file of the same name is already there. EPSS publishes one file per day, and a past
day's file is not changed afterwards. So an EPSS file is reused only in two cases:
  - it was downloaded into this same folder by an earlier, interrupted run (listed in
    retrieval.json and still matching its SHA-256);
  - CYBERAWARE_REUSE_EPSS_FROM names the working folder of a snapshot restored or published on this
    laptop, and that snapshot's copy of the day's file matches the SHA-256 in its manifest.
    The file keeps its original address and retrieval time, and reused_from names the snapshot.
retrieval.json records, for every file, its address, retrieval time (UTC), size, SHA-256 and the
publisher's Last-Modified and ETag headers, plus the EPSS days the publisher did not have.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import shutil
import sys
import urllib.error
import urllib.request
from pathlib import Path

from config import DateConfig, data_dir

config = DateConfig.from_env()
print("dates:", config.as_dict())
folder = data_dir()
raw = folder / "raw"
ledger_path = folder / "retrieval.json"
earlier = {entry["path"]: entry for entry in
           (json.loads(ledger_path.read_text())["files"] if ledger_path.exists() else [])}

# Never mix with files this script did not record (for example another dataset in data/raw/).
for part in raw.rglob("*.part"):  # an unfinished download from an interrupted run
    part.unlink()
unrecorded = sorted(path.relative_to(raw).as_posix() for path in raw.rglob("*")
                    if path.is_file() and not path.name.startswith(".")
                    and path.relative_to(raw).as_posix() not in earlier)
if unrecorded:
    sys.exit(f"{raw} holds {len(unrecorded)} files that this download did not record, such as {unrecorded[0]}. "
             "Download into a new folder: pipeline/manage.py setup --mode refresh uses data/snapshots/<id>/.")

reuse_folder = os.environ.get("CYBERAWARE_REUSE_EPSS_FROM")
reusable = {}
if reuse_folder:
    old = json.loads((Path(reuse_folder) / "manifest.json").read_text())
    reusable = {Path(entry["path"]).name: entry for entry in old["files"] if entry["source"] == "epss"}


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


# KEV: one CSV. NVD: one JSON file per year of CVE number. EPSS: one CSV per day.
files = [("kev", "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv")]
for year in range(2002, config.data_end_date.year + 1):
    files.append(("nvd", f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"))
day = config.study_start_date
while day <= config.data_end_date:
    files.append(("epss", f"https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"))
    day += timedelta(days=1)

started = datetime.now(timezone.utc).isoformat(timespec="seconds")
entries, unavailable, counts = {}, [], {"downloaded": 0, "kept": 0, "reused": 0}
for number, (source, url) in enumerate(files, 1):
    name = url.rsplit("/", 1)[1]
    path = raw / source / name
    relative = f"{source}/{name}"
    path.parent.mkdir(parents=True, exist_ok=True)
    if source == "epss":
        previous = earlier.get(relative)
        if previous and path.is_file() and sha256(path) == previous["sha256"]:
            entries[relative] = previous
            counts["kept"] += 1
            continue
        old_entry = reusable.get(name)
        if old_entry:
            old_path = Path(reuse_folder) / "raw" / old_entry["path"]
            if old_path.is_file() and sha256(old_path) == old_entry["sha256"]:
                shutil.copyfile(old_path, path)
                entries[relative] = {**old_entry, "path": relative, "reused_from": old["snapshot_id"]}
                counts["reused"] += 1
                continue
            print("not reusing", name, "from", reuse_folder, "because it does not match its manifest")
    request = urllib.request.Request(url, headers={"User-Agent": "cyberaware-course-project"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            content = response.read()
            headers = response.headers
    except urllib.error.HTTPError as error:
        if source != "epss" or error.code not in (403, 404):
            raise
        print("no EPSS file for this day:", name)  # the publisher skipped a few days
        unavailable.append(name[12:22])
        path.unlink(missing_ok=True)
        continue
    part = path.with_name(name + ".part")
    part.write_bytes(content)
    part.replace(path)
    entries[relative] = {"path": relative, "source": source, "url": url,
                         "retrieved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                         "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
                         "last_modified": headers.get("Last-Modified"), "etag": headers.get("ETag")}
    counts["downloaded"] += 1
    print("downloaded", name)
    if number % 25 == 0:  # an interrupted run keeps the EPSS days it already has
        ledger_path.write_text(json.dumps({"files": list({**earlier, **entries}.values())}, indent=2) + "\n")

ledger_path.write_text(json.dumps({
    "started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "files": list(entries.values()), "epss_days_unavailable": unavailable,
}, indent=2) + "\n")
print(f"{counts['downloaded']} downloaded, {counts['kept']} EPSS files kept from an earlier run, "
      f"{counts['reused']} reused from {reuse_folder}; {len(unavailable)} EPSS days unavailable")
