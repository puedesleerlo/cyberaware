# CyberAware: which software flaws should small IT teams fix first?

Team 8 project for 95-815 Data Engineering (Fall 2026, Mini 2). The pipeline downloads three
public sources, stores the raw files in S3, loads them into PostgreSQL as they are, cleans them,
integrates them, fills in the product lists missing from NVD records, builds serving tables that
answer the three questions, and draws the report's charts. `report/` holds the result CSV files
and charts that the final report cites; the report and slides themselves are not in this repository.

| Source | Publisher | What it is |
| :----- | :-------- | :--------- |
| NVD yearly files | NIST | One nested JSON record per CVE: publication date, status, CVSS scores, affected products |
| EPSS daily files | FIRST | One CSV per day with every CVE's predicted probability of exploitation |
| KEV catalog | CISA | One CSV of CVEs with confirmed attacks and the date CISA listed each |

## Questions

By default, flaws published by NVD from January 2024 to October 2026 (the dates are configurable below). "Early EPSS" is the score the day after
publication; "later exploited" means listed in KEV after that day.

| Question | Result tables |
| :------- | :------------ |
| Q1. If a team patches only the top 5% of each quarter's new flaws, what share of later-exploited flaws do CVSS and early EPSS each catch? | `q1_capture`, `q1_curve`, `q1_high_critical` |
| Q2. When CVSS and early EPSS disagree, which group was exploited more? | `q2_disagreement`, `q2_median` |
| Q3. Which ten vendors hold the most later-exploited flaws, and for what share of each year's flaws can no vendor be named? | `q3_top_vendors`, `q3_unknown_vendor` |

The Milestone 1 grader noted that our first Q3, recovering the product lists that 41% of NVD
records lack, is a missing-data step on the way to the vendor question rather than a question
of its own. The pipeline now runs it as that step: before Q3 counts vendors, `transform.py` fills
in each missing product, from the names the reporter wrote (rules learned from NVD's own lists)
or else from the description (an LLM), whichever was more accurate on 2,000 flaws that do have a
list (`recovery_accuracy`). Q3 reports the share of flaws still without a vendor afterwards.
The final report keeps the earlier numbering: its Q3 is this missing-product step, and its Q4 is
the vendor question, Q3 here.

## Reproduce our results

Every number in the final report comes from the CSV files in `report/results/`. They were built
from snapshot `original-2026-11`: the files downloaded on 19 November 2026 (25 NVD, 1,053 EPSS and
1 KEV file) and the LLM's 10,373 answers, 2.27 GB in all, kept in the team's private S3 bucket
with every file's SHA-256. A rebuild from that snapshot downloads nothing from the publishers and
calls no LLM.

You need Python 3.12 or later, [uv](https://docs.astral.sh/uv/), the AWS command line tool signed
in (`aws login`) with read access to the team's bucket, and a PostgreSQL server whose user may
create the database (one on your own laptop works, with `PGSSLMODE=disable`). The restored files
take 2.1 GB of disk and the prepared CSV files 0.4 GB, plus the database.

```sh
git clone https://github.com/puedesleerlo/cyberaware.git
cd cyberaware
uv sync
cp .env.example .env
# In .env set CYBERAWARE_S3_BUCKET (the team's bucket), CYBERAWARE_SNAPSHOT_ID=original-2026-11
# and the PG* settings. Leave STUDY_START_DATE, STUDY_END_DATE and DATA_END_DATE unset.
set -a; source .env; set +a
uv run python pipeline/manage.py setup --mode reproduce
uv run python pipeline/manage.py run --mode reproduce
```

`run` writes its results over the committed ones in `report/results/` and `report/figures/`, so
git shows any difference. If the rebuild matches, this prints nothing:

```sh
git diff --stat -- report/results
```

`git status -- report/results` then lists four new files. `run_config.csv` records the snapshot
ID, the SHA-256 of its manifest and the dates of the build. The other three are committed under
the final report's numbering and written by the pipeline under the numbering of this README;
`diff` prints nothing when each pair matches:

| In the final report | Committed file | Written by the pipeline |
| :------------------ | :------------- | :---------------------- |
| Q3, accuracy of the two recovery methods | `q3_accuracy.csv` | `recovery_accuracy.csv` |
| Q4, the ten vendors with the most later-exploited flaws | `q4_top_vendors.csv` | `q3_top_vendors.csv` |
| Q4, share of each year's flaws with no vendor | `q4_unknown_vendor.csv` | `q3_unknown_vendor.csv` |

```sh
diff report/results/q3_accuracy.csv report/results/recovery_accuracy.csv
diff report/results/q4_top_vendors.csv report/results/q3_top_vendors.csv
diff report/results/q4_unknown_vendor.csv report/results/q3_unknown_vendor.csv
```

The charts follow the same names (`q3_accuracy.png` becomes `recovery_accuracy.png`, and
`q4_*.png` become `q3_*.png`). They are redrawn but not compared, since image bytes differ between
machines. To build the snapshot twice in disposable databases and compare the two, see "Checking
that a snapshot reproduces".

**Without access to the team's bucket.** NVD and KEV replace their files every day, so a new
download cannot give the same numbers. `--mode refresh` (see "Reproduce or refresh") builds the
same tables from the publishers' current files. It needs the Claude Code command line for the LLM
answers and a bucket of your own, where it publishes the new snapshot.

## Setup and runs

You need Python 3.12 or later, [uv](https://docs.astral.sh/uv/), the AWS command line tool
(signed in), a PostgreSQL server and, for refresh mode only, the Claude Code command line
(`claude`). Everything runs from the project root through one entry point,
`pipeline/manage.py`, with `.env` loaded.

### First time

```sh
uv sync
cp .env.example .env        # fill in CYBERAWARE_S3_BUCKET, CYBERAWARE_SNAPSHOT_ID and the PG* settings
set -a; source .env; set +a
uv run python pipeline/manage.py setup --mode reproduce
uv run python pipeline/manage.py run --mode reproduce
```

`setup` can be run again at any time; a second run with nothing changed only verifies. It:

1. checks the Python packages, the settings, AWS access (`aws sts get-caller-identity`, whose
   output is never printed) and PostgreSQL access, and lists every problem at once. If anything
   is missing it stops before changing anything;
2. creates `PGDATABASE` if it does not exist and the PostgreSQL user may create databases
   (`CREATE DATABASE` with a quoted identifier). It never drops a database or touches a schema,
   and it creates no AWS resources and changes no IAM settings;
3. retrieves the inputs into the snapshot's working folder, `data/snapshots/<snapshot id>/`.

### Later runs

```sh
set -a; source .env; set +a
uv run python pipeline/manage.py run --mode reproduce
```

`run` first checks that `setup` completed for this snapshot and mode, that the date settings fit
the snapshot, and that `raw/` holds exactly the manifest's files with their SHA-256. Only then
does it run `prepare -> load -> transform -> analyze`, one Python process per step, with the
dates passed as literal values. A failed step stops the run with its exit code; the later steps
do not run. Each run rebuilds the project tables from the start, as before: `load.py` replaces
the `raw` tables, the `clean` schema and `dq.before_after`, `dq.quality_log` and `dq.profile`,
and `transform.py` replaces the `integrated` and `serve` schemas.

The snapshot ID, the SHA-256 of its manifest, the dates and the run configuration (`exact`,
`subset` or `refresh`) are saved in `clean.run_config` and `serve.run_config`, and exported to
`report/results/run_config.csv` with the other results.

### Reproduce or refresh

| | `--mode reproduce` | `--mode refresh` |
| :-- | :-- | :-- |
| Inputs | The S3 snapshot named by `CYBERAWARE_SNAPSHOT_ID` | New downloads from NIST, FIRST and CISA |
| Downloads from publishers | Never | NVD and KEV always; EPSS days not already in the folder |
| LLM calls | Never; a missing answer stops `transform.py` | Only for requests without an answer |
| Dates | The snapshot's recorded dates; others only with `--subset` | Settings or fixed defaults, recorded at setup |
| After the run | Nothing more | Publishes a new snapshot to S3 |

**Reproduce.** `setup` reads `s3://<bucket>/<prefix>/<snapshot id>/manifest.json` and restores
only the files it lists, under `files/`. A file already in `raw/` is kept only if its size and
SHA-256 match the manifest; any other file there (another snapshot's, a stale copy, a changed
file) is moved to `data/snapshots/<id>/set_aside/<time>/`, never deleted, and the right file is
downloaded and checked again. `--reuse-local DIR` copies a file from `DIR` instead of
downloading it when that copy's SHA-256 matches. A missing manifest, a missing or corrupt file
in S3, or a manifest in S3 that differs from the one restored earlier stops `setup` with a
message; nothing falls back to the publishers or the LLM.

Leave `STUDY_START_DATE`, `STUDY_END_DATE` and `DATA_END_DATE` unset for an exact reproduction:
they take the dates recorded in the manifest. Other dates stop the run, unless you add
`--subset`; then they must lie inside the snapshot's coverage (from its first EPSS day to its
data end date), and the run is recorded with `run_configuration = subset`. A subset may need LLM
answers that the snapshot does not hold (the 2,000-flaw test sample depends on the population);
`transform.py` then stops and names the first missing request.

```sh
# exact reproduction
uv run python pipeline/manage.py run --mode reproduce
# a validated subset: publications to the end of 2025, same data cutoff
STUDY_END_DATE=2025-12-31 uv run python pipeline/manage.py run --mode reproduce --subset
```

**Refresh.** Set a new `CYBERAWARE_SNAPSHOT_ID` (a refresh never reuses one), choose the
dates, then:

```sh
export CYBERAWARE_SNAPSHOT_ID=2027-01-15-refresh
export STUDY_END_DATE=2026-12-31 DATA_END_DATE=2027-01-15
uv run python pipeline/manage.py setup --mode refresh
uv run python pipeline/manage.py run --mode refresh
```

`setup --mode refresh` downloads into a new folder, `data/snapshots/<new id>/`, and records in
`retrieval.json` each file's address, retrieval time (UTC), size, SHA-256 and the publisher's
`Last-Modified` and `ETag` headers, and the EPSS days the publisher did not have. The retrieval
time is kept apart from the analytical dates: `DATA_END_DATE` is a cutoff applied to the data,
and it may not be later than today. NVD and KEV are always downloaded again. They are the
publishers' current files, so a refresh does **not** reconstruct how NVD or KEV looked on an
earlier date; the manifest says so. EPSS files are reused only under this policy:

- a past EPSS day's file is not changed by its publisher, so an EPSS file downloaded into the
  same folder by an interrupted `setup` is kept if it still matches its recorded SHA-256;
- `--reuse-epss-from <snapshot id>` copies EPSS days from a snapshot restored or published on
  this laptop, when its copy matches its manifest. Each such file keeps its original address
  and retrieval time and records `reused_from`. Without the option nothing is reused.

The LLM cache starts empty, or, with `--reuse-llm-from <snapshot id>`, from that snapshot's
verified answers. Answers are keyed by CVE and input, so a description that NVD has revised
since keeps its earlier answer; start empty to avoid that. `run --mode refresh` asks the LLM
only for requests without an answer and stops if any is still missing.

After the four steps succeed, `run --mode refresh` writes `manifest.json` and publishes the
snapshot: every file with `aws s3api put-object --if-none-match "*" --checksum-sha256 ...`, so
S3 rejects corrupted uploads and never replaces an existing object, then the manifest, last. An
object already there is accepted only if S3 holds the same SHA-256 for it; otherwise the
publication stops. A snapshot whose manifest is missing is therefore incomplete and cannot be
restored. Finally the manifest's SHA-256 is added to the build's `run_config` tables and the
results are exported again.

The manifest holds the snapshot ID, the kind (`refresh` or `archive`), the dates and the
coverage, the EPSS days unavailable, the retrieval times, every file (path, size, SHA-256, source,
origin), a summary of the LLM answers (count, models, seed), and code identifiers (git commit and
whether `pipeline/`, `pyproject.toml` or `uv.lock` had uncommitted changes, a SHA-256 over the
pipeline files, the SHA-256 of `uv.lock`, the Python and package versions).

### Recovering from an interrupted run

| What stopped | What to do |
| :-- | :-- |
| `setup --mode reproduce` (network, disk) | Run it again: verified files are kept, unfinished `.part` files are removed, the rest is downloaded. |
| `setup --mode refresh` | Run it again with the same snapshot ID and dates: NVD and KEV are downloaded again, EPSS days already downloaded and verified are kept. |
| `run`, any step | Fix the cause shown and run again; every step rebuilds its output. `load.py` runs in one transaction, so a failure leaves its tables as they were. |
| `run --mode refresh`, in `transform.py` (LLM) | Run it again: the answers received are saved, only the missing ones are asked. |
| `run --mode refresh`, while publishing | `uv run python pipeline/manage.py publish`. Files already uploaded with the same SHA-256 are skipped; the manifest goes last. |
| AWS session expired | `aws login`, then repeat the command. |
| PostgreSQL unreachable or the database missing | Fix the `PG*` settings in `.env`, or ask for the database to be created, then `setup` again. |

If a resource that worked before suddenly answers "Access Denied", check the project's spend
limit in AWS Settings > Billing.

### Archiving the existing raw files and LLM cache

The files downloaded on 19 November 2026 (`data/raw/`, including `data/raw/llm/llm_answers.csv`)
were copied to `s3://<bucket>/raw/` with `upload.py` in the earlier workflow, without a
manifest. On 6 December 2026 `archive` published them as snapshot `original-2026-11`, the one
"Reproduce our results" restores. On the laptop that holds `data/raw/`, the last two commands
build that snapshot without downloading its files again:

```sh
set -a; source .env; set +a
export CYBERAWARE_SNAPSHOT_ID=original-2026-11
unset STUDY_START_DATE STUDY_END_DATE DATA_END_DATE   # the dates these files were prepared for (the defaults)
uv run python pipeline/manage.py archive --from data/raw              # done on 6 December 2026
uv run python pipeline/manage.py setup --mode reproduce --reuse-local data/raw
uv run python pipeline/manage.py run --mode reproduce
```

`archive` uploads to `s3://<bucket>/snapshots/<id>/` and never writes under `raw/`, so the
current archive stays as it is; like a refresh, it never replaces an existing object and uploads
the manifest last. It records only what is known now: each file's path, size, SHA-256 and local
modification time, the configured dates, the EPSS days missing from the copy (2024-12-01), the
LLM answers and the code identifiers. It records no download addresses or retrieval times
(`retrieved_at` is empty, and the manifest's note says why). It refuses a folder without the
LLM answers, the KEV file or an NVD year file. If it is interrupted, run it again: it reuses the
manifest it wrote in `data/snapshots/<id>/` and skips the files already uploaded.

`upload.py` still copies `data/raw/` to `raw/` with `aws s3 sync`, which replaces changed
files; use snapshots instead.

### Checking that a snapshot reproduces

```sh
uv run python pipeline/manage.py verify --work-dir /tmp/cyberaware-verify
```

`verify` restores the snapshot twice from S3, into `<work dir>/a/` and `<work dir>/b/`, builds
each into a new database (`cyberaware_verify_<random>_a` and `_b`), and compares the two folders
of result CSV files, each read with its rows sorted. It downloads nothing from the publishers
and makes no LLM calls. It drops the two databases it created (`--keep-databases` keeps them)
and never touches another database, but it needs a PostgreSQL user that may create databases:
point `PGHOST` at a server where that is acceptable, such as one on your laptop. Charts are not
compared, since image bytes differ between machines. To compare two folders of results yourself:
`uv run python pipeline/manage.py compare report/results <work dir>/a/report/results`.

### Steps by hand

Each step still runs on its own, on `data/` and `report/` (or `CYBERAWARE_DATA_DIR` and
`CYBERAWARE_REPORT_DIR`), with the dates from the settings or the fixed defaults:

```sh
uv run python pipeline/download.py          # sources -> data/raw/ (a new folder: it refuses files it did not record)
uv run python pipeline/prepare.py           # data/raw/ -> data/prepared/   NVD JSON and EPSS daily files become 5 CSV files
uv run python pipeline/load.py              # data/prepared/ -> PostgreSQL  load, measure, clean, measure again, check
uv run python pipeline/transform.py         # clean -> integrated -> serve   match the sources, fill missing products (rules, LLM), build result tables
uv run python pipeline/analyze.py           # serve -> report/results/*.csv and report/figures/*.png
uv run python -m http.server 8000           # then open http://localhost:8000/dashboard/   the dashboard reads report/results/*.csv
```

`dashboard/index.html` is one HTML page that draws the three answers, and the missing-product step, with D3 from the CSV files in
`report/results/`. Browsers do not let a page opened as a file read other files, so serve the
project folder as above instead of double-clicking it.

`transform.py` calls Claude Haiku through the Claude Code command line (`claude -p`) only for
records not yet in the LLM answers file, and only when `CYBERAWARE_LLM_CALLS` is not `0`.

On a laptop with a local PostgreSQL, `prepare.py` took 2.5 minutes and `load.py` 70 seconds.
On the team's RDS database, run from a laptop, `load.py` took 6.4 minutes, `transform.py` 3.8
minutes and `analyze.py` 5 seconds.

### Tests

```sh
uv run python -m unittest discover -s tests -v
```

The tests use a stand-in for the AWS command line (`tests/fake_aws.py`, a local folder as the
bucket), mocked publishers and a `claude` stand-in that fails if called. They cover snapshot
selection, date compatibility, hash verification, missing inputs, stale local files, refresh
downloads and EPSS reuse, publishing without overwriting, database creation and step failures.
With `CYBERAWARE_TEST_DSN` pointing to a **disposable** PostgreSQL database, the SQL date tests
also run (they rebuild that database's schemas), and a database test creates and drops one
randomly named database on the same server.

## Date configuration

`pipeline/config.py` is the shared configuration file. Its fixed defaults can be overridden
with optional environment variables in `.env`; load them **before any pipeline step** with
`set -a; source .env; set +a`. Unset or blank values use the defaults, except in reproduce
mode, where they use the snapshot's recorded dates. All bounds are inclusive.

| Environment variable | Default | Meaning |
| :------------------- | :------ | :------ |
| `CYBERAWARE_S3_BUCKET` | none (required by `manage.py`) | The S3 bucket that holds the snapshots |
| `CYBERAWARE_SNAPSHOT_PREFIX` | `snapshots` | Folder in the bucket: snapshots are `<prefix>/<snapshot id>/` |
| `CYBERAWARE_SNAPSHOT_ID` | none (required by `manage.py`) | The snapshot to restore (reproduce) or to create (refresh, archive) |
| `CYBERAWARE_PG_MAINTENANCE_DB` | `postgres` | The database `setup` connects to, to check for and create `PGDATABASE` |

The snapshot ID names a dataset, not a period: two snapshots can cover the same publication
dates and still differ, because NVD and KEV revise their records. The manifest records the
dates and the retrieval times separately.

| Environment variable | Default | Meaning |
| :------------------- | :------ | :------ |
| `STUDY_START_DATE` | `2024-01-01` | First publication day in the study and prepared NVD data; first EPSS download day |
| `STUDY_END_DATE` | `2026-10-31` | Last publication day in the study population |
| `DATA_END_DATE` | `2026-11-19` | Last EPSS download/score day, last prepared NVD publication day, and last allowed KEV listing day |

Dates must be `YYYY-MM-DD`, with `STUDY_START_DATE <= STUDY_END_DATE <= DATA_END_DATE`.
The separate data cutoff preserves the follow-up after the last study publication.
Only the two end dates also accept `today` (case-insensitive), which explicitly opts into
the machine's current local calendar date. Nothing reads the clock with the fixed defaults.
For example, to include publications and observations through today:

```sh
export STUDY_START_DATE=2024-01-01
export STUDY_END_DATE=today
export DATA_END_DATE=today
uv run python pipeline/config.py  # show the resolved dates
```

`manage.py` resolves the dates once per command and passes the literal values to every
step, and it never replaces a configured cutoff with today's date. Run by hand, `today`
resolves separately each time a script starts, so use literal dates for multi-step runs. After
changing dates, rerun download as needed, then prepare, load, transform, and analyze. Preparation filters existing raw files too, so files outside the new window are
not silently included. `data/prepared/run_config.json` records the resolved dates; loading
rejects a mismatch and asks you to prepare again (including older prepared files without this
metadata). Loading saves the dates in `clean.run_config`; transformation copies them to
`serve.run_config`, with the snapshot ID, manifest SHA-256 and run configuration when
`manage.py` runs the steps. Analysis exports `report/results/run_config.csv`, and the chart and
dashboard date labels follow those saved dates. Downstream steps use the loaded dates even
if environment variables change afterwards.

The cutoff filters publication, score and KEV listing dates; it does **not** reconstruct an
old NVD or KEV snapshot. A fresh download still retrieves the publishers' current NVD/KEV
files. Reproduce a saved snapshot (raw files and complete LLM cache) to repeat an earlier run.

## Other fixed parameters

These remain in code; changing the date window does not change the analysis policies.

| Parameter | Current value | Where |
| :-------- | :------------ | :---- |
| NVD yearly feeds | Start at 2002, including older CVE IDs published during the study | `download.py` |
| EPSS retention / early score | Retain days 0–30; prefer day 1, otherwise first available day 2–30 | `prepare.py`, `3_clean.sql`, `6_integrate.sql` |
| Recovery test / training sample | Up to 2,000 / 20,000 CVEs; selected by MD5 of CVE ID | `6_integrate.sql` |
| Description matching | One-, two-, three-word keys; minimum 2 characters; at least 3 mentions and 50% correct vendor matches | `6_integrate.sql` |
| Q1 patching budget | Main result 5%; curve 1–100% in steps of 1%, grouped by quarter | `7_serve.sql` |
| CVSS selection / severity | Primary score first; versions 3.1, 3.0, 4.0, 2.0; High/Critical begins at 7 | `7_serve.sql` |
| Q2 EPSS split | Median of compared flaws; alternative percentile cutoff 0.5 | `7_serve.sql` |
| Q3 vendor ranking | Top 10 vendors | `7_serve.sql` |
| Recovery method | Rules for reporter names, LLM for descriptions without reporter names; fixed choice based on the original evaluation | `7_serve.sql` |
| LLM execution | `haiku` model alias, 40 records per call, 6 concurrent calls; fixed prompt and cache path | `transform.py` |
| Download behavior | Fixed source URLs, 120-second timeout, NVD and KEV always downloaded again, EPSS reuse as described above, tolerate EPSS HTTP 403/404 | `download.py` |
| Snapshot transfers | 8 files at a time; SHA-256 for every file; conditional uploads that never overwrite | `manage.py` |
| Paths and presentation | Fixed file names under the data and report folders, chart titles and styling, dashboard budget range 1–60% | Python scripts, `dashboard/index.html` |

The report's prose and some chart/dashboard conclusions describe the original results;
review them after changing the study window. The date labels update automatically.

## Where data lives

| Name | Kind | Holds |
| :--- | :--- | :---- |
| `data/raw/` | folder on your laptop (not committed) | The files downloaded on 19 November 2026, unchanged: 25 NVD files, 1,053 EPSS files, 1 KEV file, and the LLM answers |
| `s3://<bucket>/raw/` | S3 prefix | The team's earlier copy of `data/raw/`, same folders, no manifest |
| `s3://<bucket>/snapshots/<id>/` | S3 prefix | One snapshot: `files/<path>` and `manifest.json` (uploaded last). Never overwritten. |
| `data/snapshots/<id>/` | folder on your laptop (not committed) | A snapshot's working folder: `raw/` (exactly the manifest's files), `prepared/`, `manifest.json`, `setup.json`, and for a refresh `retrieval.json` and `manifest.draft.json`. `set_aside/` holds files moved out of `raw/`; delete it when you no longer need them. |
| `data/prepared/` | folder on your laptop (not committed) | Five CSV files on their way into PostgreSQL, for steps run by hand. Safe to delete. |
| `raw` | PostgreSQL schema | Six tables, every column as text, no keys |
| `clean` | PostgreSQL schema | Six typed data tables with keys, plus the resolved dates in `run_config` |
| `dq` | PostgreSQL schema | `before_after` (what the cleaning changed), `quality_log` (checks) and `profile` (the counts behind the report's table of quality issues) |
| `integrated` | PostgreSQL schema | Early EPSS per flaw, NVD's name dictionary, rule and LLM product matches, KEV vendor crosswalk |
| `serve` | PostgreSQL schema | `recovered_products` and its test (`recovery_test`, `recovery_accuracy`), `flaw` (one row per population flaw), `flaw_vendor`, the result tables of each question |
| `report/results/` | CSV files (committed) | Every `serve` result table, exported by `analyze.py`, and the three `dq` tables (`dq_*.csv`), exported by `load.py` |

NVD and KEV change every day at the same web address. The numbers below come from the
files downloaded on 19 November 2026. To take a new copy, use `--mode refresh` with a new
snapshot ID (see "Reproduce or refresh").

## Files

| File | What it does |
| :--- | :----------- |
| `manage.py` | The entry point: `setup` and `run` in reproduce or refresh mode, `publish`, `archive`, `verify` and `compare`. Restores and publishes snapshots, checks every input's SHA-256, and runs the steps in order. |
| `config.py` | Shared fixed date defaults, optional environment overrides, explicit `today`, validation, prepared-date checks, the snapshot settings and the data and report folders. |
| `download.py` | Downloads the KEV CSV, the NVD yearly JSON files and the EPSS daily CSV files into a folder of its own, and records each file's origin in `retrieval.json`. |
| `upload.py` | Older: copies `data/raw/` to `s3://<bucket>/raw/` with `aws s3 sync`, replacing changed files. Superseded by snapshots. |
| `prepare.py` | Flattens the NVD JSON into four CSV files, and keeps each CVE's EPSS scores for its first 30 days. |
| `load.py` | Copies the CSV files into the raw tables and runs the five SQL files in order, in one transaction. Prints `dq.before_after` and `dq.quality_log`, and writes the three `dq` tables to `report/results/` as CSV. |
| `1_raw_tables.sql` | Six raw tables, every column as text, no keys. |
| `2_measure_before.sql` | Measures the raw tables: data types, blank or placeholder text, null values, duplicate rows. |
| `3_clean.sql` | Six clean tables: data types, missing values as NULL, duplicates removed, then keys. |
| `4_measure_after.sql` | The same measures on the clean tables, only for what the cleaning changed. |
| `5_checks.sql` | The quality log: what stops the load, rows left out, and the issues cleaning cannot solve. Also `dq.profile`, the counts behind the report's table of quality issues. |
| `transform.py` | Runs `6_integrate.sql`, asks the LLM for the missing-product records not yet answered, loads the answers and runs `7_serve.sql`. |
| `6_integrate.sql` | Early EPSS per flaw, rule-based product matching, and CISA's vendor spellings matched to NVD's. |
| `7_serve.sql` | The serving tables: the recovered products and their accuracy test, `serve.flaw`, `serve.flaw_vendor`, the Q1-Q3 result tables and the integration match rates. |
| `analyze.py` | Reads only `serve`; writes each result table as CSV and the report's charts. |

## Before and after cleaning

From `dq.before_after`, on the files downloaded on 19 November 2026.

| Table | Column | Measure | Before | Cleaning | After |
| :---- | :----- | :------ | -----: | :------- | ----: |
| `kev` | `date_added` | data type | text | converted to date | date |
| `nvd_cve` | `published` | data type | text | converted to timestamp | timestamp |
| `nvd_cvss` | `base_score` | data type | text | converted to number | numeric |
| `epss_scores` | `score_date` | data type | text | converted to date | date |
| `epss_scores` | `epss` | data type | text | converted to number | numeric |
| `epss_scores` | `percentile` | data type | text | converted to number | numeric |
| `kev` | `vendor_project` | blank text | 0 | set to NULL | 0 |
| `kev` | `vendor_project` | null values | 0 | blank text set to NULL | 0 |
| `kev` | `product` | blank text | 0 | set to NULL | 0 |
| `kev` | `product` | null values | 0 | blank text set to NULL | 0 |
| `nvd_cve` | `description` | blank text | 0 | set to NULL | 0 |
| `nvd_cve` | `description` | null values | 0 | blank text set to NULL | 0 |
| `nvd_affected` | `vendor` | blank or placeholder text | 20,160 | `n/a`, `na`, `unknown`, `-` and `*` set to NULL | 0 |
| `nvd_affected` | `vendor` | null values | 1,050 | placeholders set to NULL | 21,072 |
| `nvd_affected` | `product` | blank or placeholder text | 13,443 | `n/a`, `na`, `unknown`, `-` and `*` set to NULL | 0 |
| `nvd_affected` | `product` | null values | 1,050 | placeholders set to NULL | 14,414 |
| `kev` | `cve_id` | duplicate rows | 0 | earliest listing kept | 0 |
| `nvd_cve` | `cve_id` | duplicate rows | 0 | one row kept per CVE | 0 |
| `nvd_cvss` | `cve_id`, `cvss_version`, `source`, `source_type` | duplicate rows | 0 | highest score kept | 0 |
| `nvd_cve_product` | `cve_id`, `vendor`, `product` | duplicate rows | 359,168 | one row kept per CVE, vendor and product | 0 |
| `nvd_affected` | `cve_id`, `vendor`, `product` | duplicate rows | 83,930 | one row kept | 0 |
| `epss_scores` | `cve_id`, `score_date` | duplicate rows | 0 | highest score kept | 0 |

- In `nvd_affected` the null values rise because the placeholders become NULL. The rows fall from
  492,935 to 409,003 once repeated rows are removed.
- In `nvd_cve_product`, "before" counts the 631,794 raw rows that name a flawed product; 272,626
  remain, one per CVE, vendor and product.
- The issues that cleaning cannot solve (no CVSS score, no product list, no EPSS score the day
  after publication) are counted in `dq.quality_log`.

## Tables

| Clean table | Primary key | Foreign key | Columns |
| :---------- | :---------- | :---------- | :------ |
| `clean.nvd_cve` | `cve_id` | | `published`, `vuln_status`, `description`, `in_population` |
| `clean.nvd_cvss` | `cve_id`, `cvss_version`, `source`, `source_type` | `cve_id` to `nvd_cve` | `base_score`, `base_severity` |
| `clean.nvd_cve_product` | `cve_id`, `vendor`, `product` | `cve_id` to `nvd_cve` | |
| `clean.nvd_affected` | none (vendor or product can be NULL) | `cve_id` to `nvd_cve` | `vendor`, `product` |
| `clean.epss_scores` | `cve_id`, `score_date` | `cve_id` to `nvd_cve` | `epss`, `percentile`, `days_since_published` |
| `clean.kev` | `cve_id` | none (most KEV flaws are older than 2024) | `date_added`, `vendor_project`, `product` |

See the result:

```sql
SELECT * FROM dq.before_after;
SELECT * FROM dq.quality_log;
SELECT * FROM raw.kev   WHERE cve_id = 'CVE-2024-3400';
SELECT * FROM clean.kev WHERE cve_id = 'CVE-2024-3400';
```

## Repository layout

```text
pipeline/  the pipeline: manage.py (entry point), 6 step scripts, shared config.py, and 7 SQL files
dashboard/ one HTML page (D3) that reads report/results/*.csv
data/      raw files, prepared CSV files and snapshot working folders (not committed)
tests/     unit tests, and fake_aws.py, a stand-in for the AWS command line
report/    the result CSV files and charts that the final report cites
```
