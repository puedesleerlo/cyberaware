"""Step 2: turn the downloaded files into CSV files that PostgreSQL can load.

Run from the project root: uv run python pipeline/prepare.py
(pipeline/manage.py runs it in a snapshot's working folder: CYBERAWARE_DATA_DIR).

NVD is nested JSON, so the fields the questions use are flattened into four CSV files.
EPSS repeats every CVE in every daily file (about 308 million rows in total), so only each
CVE's scores from its publication day to 30 days later are kept.
"""
import csv
import gzip
import json

import ijson
import pandas as pd

from config import DateConfig, data_dir, run_metadata

config = DateConfig.from_env()
print("dates:", config.as_dict())
start_day = config.study_start_date.isoformat()
end_day = config.data_end_date.isoformat()
raw = data_dir() / "raw"
out = data_dir() / "prepared"
out.mkdir(parents=True, exist_ok=True)

# NVD. The yearly files are grouped by the year in the CVE number, not by publication date,
# so every file is read. Keep publications from the study start through the data cutoff;
# load.py separately marks the study population using the study end date.
# Each file is read as a stream, because the largest one is 566 MB of JSON.
published = {}  # CVE number -> publication date, used below to select the EPSS rows
with (open(out / "nvd_cve.csv", "w", newline="", encoding="utf-8") as cve_file,
      open(out / "nvd_cvss.csv", "w", newline="", encoding="utf-8") as cvss_file,
      open(out / "nvd_cpe.csv", "w", newline="", encoding="utf-8") as cpe_file,
      open(out / "nvd_affected.csv", "w", newline="", encoding="utf-8") as affected_file):
    cve, cvss, cpe, affected = csv.writer(cve_file), csv.writer(cvss_file), csv.writer(cpe_file), csv.writer(affected_file)
    cve.writerow(["cve_id", "published", "vuln_status", "description"])
    cvss.writerow(["cve_id", "source", "type", "version", "base_score", "base_severity"])
    cpe.writerow(["cve_id", "vulnerable", "criteria"])
    affected.writerow(["cve_id", "vendor", "product"])
    for path in sorted(raw.rglob("nvdcve-2.0-*.json.gz")):
        with gzip.open(path, "rb") as f:
            for item in ijson.items(f, "vulnerabilities.item"):
                record = item["cve"]
                if not start_day <= record["published"][:10] <= end_day:
                    continue
                cve_id = record["id"]
                published[cve_id] = record["published"][:10]
                english = [d["value"] for d in record.get("descriptions") or [] if d["lang"] == "en"]
                cve.writerow([cve_id, record["published"], record.get("vulnStatus"), english[0] if english else None])
                # CVSS scores: a record can have several (different versions, different sources).
                for name, scores in (record.get("metrics") or {}).items():
                    if name.startswith("cvssMetric"):
                        for score in scores:
                            data = score["cvssData"]
                            cvss.writerow([cve_id, score.get("source"), score.get("type"), data.get("version"),
                                           data.get("baseScore"), data.get("baseSeverity") or score.get("baseSeverity")])
                # Product list written by NVD, as CPE identifiers such as cpe:2.3:a:apache:tomcat:...
                for configuration in record.get("configurations") or []:
                    for node in configuration.get("nodes") or []:
                        for match in node.get("cpeMatch") or []:
                            cpe.writerow([cve_id, str(match.get("vulnerable")).lower(), match.get("criteria")])
                # Vendor and product names written by the organization that reported the flaw.
                for source in record.get("affected") or []:
                    for entry in source.get("affectedData") or []:
                        affected.writerow([cve_id, entry.get("vendor"), entry.get("product")])
        print("nvd:", path.name, "read,", len(published), "records kept so far")

# EPSS. For each daily file, keep the rows of CVEs published 0 to 30 days before the file's date.
# The first line of each file is a comment, and the date comes from the file name.
published = pd.to_datetime(pd.Series(published, dtype=str))
paths = sorted(path for path in raw.rglob("epss_scores-*.csv.gz")
               if start_day <= path.name[12:22] <= end_day)
kept = 0
with open(out / "epss_scores.csv", "w", newline="", encoding="utf-8") as f:
    f.write("cve,epss,percentile,score_date\n")
    for number, path in enumerate(paths, 1):
        score_date = path.name[12:22]
        scores = pd.read_csv(path, comment="#", dtype=str, keep_default_na=False)
        days = (pd.Timestamp(score_date) - scores["cve"].map(published)).dt.days
        selected = scores[days.between(0, 30)].assign(score_date=score_date)
        selected.to_csv(f, header=False, index=False)
        kept += len(selected)
        if number % 100 == 0 or number == len(paths):
            print("epss:", number, "of", len(paths), "files read,", kept, "rows kept")

# load.py checks this to prevent silently loading files prepared for a different window or snapshot.
(out / "run_config.json").write_text(json.dumps({**config.as_dict(), **run_metadata()}, indent=2) + "\n")
