# CyberAware: which software flaws should small IT teams fix first?

Team 8 project for 95-815 Data Engineering (Fall 2026, Mini 2). The pipeline downloads three
public sources, stores the raw files in S3, loads them into PostgreSQL as they are, cleans them,
integrates them, builds serving tables that answer the four questions, and draws the report's
charts. The final report and slides are in `report/` (`sh report/build_final.sh` builds them).

| Source | Publisher | What it is |
| :----- | :-------- | :--------- |
| NVD yearly files | NIST | One nested JSON record per CVE: publication date, status, CVSS scores, affected products |
| EPSS daily files | FIRST | One CSV per day with every CVE's predicted probability of exploitation |
| KEV catalog | CISA | One CSV of CVEs with confirmed attacks and the date CISA listed each |

## Run

You need Python 3.12 or later, [uv](https://docs.astral.sh/uv/), the AWS command line tool
(signed in) and a PostgreSQL server. Run `uv sync` once, copy `.env.example` to `.env`, fill in
the PostgreSQL settings and load them with `set -a; source .env; set +a`.

From the project root:

```sh
uv run python pipeline/download.py          # sources -> data/raw/
uv run python pipeline/upload.py <bucket>   # data/raw/ -> s3://<bucket>/raw/
uv run python pipeline/prepare.py           # data/raw/ -> data/prepared/   NVD JSON and EPSS daily files become 5 CSV files
uv run python pipeline/load.py              # data/prepared/ -> PostgreSQL  load, measure, clean, measure again, check
uv run python pipeline/transform.py         # clean -> integrated -> serve   match the sources, ask the LLM (Q3), build result tables
uv run python pipeline/analyze.py           # serve -> report/results/*.csv and report/figures/*.png
uv run python -m http.server 8000           # then open http://localhost:8000/dashboard/   the dashboard reads report/results/*.csv
```

`dashboard/index.html` is one HTML page that draws the four answers with D3 from the CSV files in
`report/results/`. Browsers do not let a page opened as a file read other files, so serve the
project folder as above instead of double-clicking it.

`transform.py` calls Claude Haiku through the Claude Code command line (`claude -p`) only for
records not yet in `data/raw/llm/llm_answers.csv`. With that file in place (it is in the S3
bucket with the other raw files), a re-run makes no LLM calls and gives the same tables.

A teammate who wants the same raw files skips the download and copies them from the bucket:
`aws s3 sync s3://<bucket>/raw data/raw`.

On a laptop with a local PostgreSQL, `prepare.py` took 2.5 minutes and `load.py` 70 seconds.
On the team's RDS database, run from a laptop, `load.py` took 6.4 minutes, `transform.py` 3.8
minutes and `analyze.py` 5 seconds.

`load.py` replaces the `raw` tables, the `clean` schema, `dq.before_after`, `dq.quality_log` and
`dq.profile` in the database it connects to. `transform.py` replaces the `integrated` and `serve` schemas.

## Where data lives

| Name | Kind | Holds |
| :--- | :--- | :---- |
| `data/raw/` | folder on your laptop (not committed) | The downloaded files, unchanged: 25 NVD files, 1,053 EPSS files, 1 KEV file |
| `s3://<bucket>/raw/` | S3 prefix | The team's copy of `data/raw/`, same folders |
| `data/prepared/` | folder on your laptop (not committed) | Five CSV files on their way into PostgreSQL. Safe to delete. |
| `raw` | PostgreSQL schema | Six tables, every column as text, no keys |
| `clean` | PostgreSQL schema | Six typed tables with keys |
| `dq` | PostgreSQL schema | `before_after` (what the cleaning changed), `quality_log` (checks) and `profile` (the counts behind the report's table of quality issues) |
| `integrated` | PostgreSQL schema | Early EPSS per flaw, NVD's name dictionary, rule and LLM product matches, KEV vendor crosswalk |
| `serve` | PostgreSQL schema | `flaw` (one row per population flaw), `flaw_vendor`, one result table per question |
| `report/results/` | CSV files (committed) | Every `serve` result table, exported by `analyze.py`, and the three `dq` tables (`dq_*.csv`), exported by `load.py` |

NVD and KEV change every day at the same web address. The numbers below come from the
files downloaded on 19 November 2026. To take a new copy, delete `data/raw/nvd` and
`data/raw/kev` and run the four steps again.

## Files

| File | What it does |
| :--- | :----------- |
| `download.py` | Downloads the KEV CSV, the NVD yearly JSON files and the EPSS daily CSV files. Skips files already present. |
| `upload.py` | Copies `data/raw/` to the S3 bucket with `aws s3 sync`. Sends only new or changed files. |
| `prepare.py` | Flattens the NVD JSON into four CSV files, and keeps each CVE's EPSS scores for its first 30 days. |
| `load.py` | Copies the CSV files into the raw tables and runs the five SQL files in order, in one transaction. Prints `dq.before_after` and `dq.quality_log`, and writes the three `dq` tables to `report/results/` as CSV. |
| `1_raw_tables.sql` | Six raw tables, every column as text, no keys. |
| `2_measure_before.sql` | Measures the raw tables: data types, blank or placeholder text, null values, duplicate rows. |
| `3_clean.sql` | Six clean tables: data types, missing values as NULL, duplicates removed, then keys. |
| `4_measure_after.sql` | The same measures on the clean tables, only for what the cleaning changed. |
| `5_checks.sql` | The quality log: what stops the load, rows left out, and the issues cleaning cannot solve. Also `dq.profile`, the counts behind the report's table of quality issues. |
| `transform.py` | Runs `6_integrate.sql`, asks the LLM for the Q3 records not yet answered, loads the answers and runs `7_serve.sql`. |
| `6_integrate.sql` | Early EPSS per flaw, rule-based product matching, and CISA's vendor spellings matched to NVD's. |
| `7_serve.sql` | The serving tables: `serve.flaw`, `serve.flaw_vendor`, the Q1-Q4 result tables and the integration match rates. |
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
pipeline/  the pipeline: 6 Python scripts and 7 SQL files
dashboard/ one HTML page (D3) that reads report/results/*.csv
data/      raw files and prepared CSV files (not committed)
report/    final report and slides (Markdown sources, build script, figures, result CSV files)
docs/      course instructions and rubrics
```
