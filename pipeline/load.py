"""Step 3: load the CSV files into PostgreSQL, measure, clean, measure again and run the checks.

Run from the project root: uv run python pipeline/load.py
(pipeline/manage.py runs it with CYBERAWARE_DATA_DIR and CYBERAWARE_REPORT_DIR set).

The connection comes from the standard PostgreSQL variables (PGHOST, PGPORT, PGUSER,
PGPASSWORD, PGDATABASE). Everything runs in one transaction: if any step fails, or a
critical check fails, the database stays as it was. Then the three dq tables (before_after,
quality_log, profile) are written to report/results/ as CSV, next to the serving results.
clean.run_config keeps the dates and, when manage.py runs the step, the snapshot ID, the
SHA-256 of its manifest and the run configuration (exact, subset or refresh).
"""
import sys
from pathlib import Path

import psycopg

from config import DateConfig, data_dir, report_dir, run_metadata

config = DateConfig.from_env()
metadata = run_metadata()
config.check_prepared(data_dir() / "prepared/run_config.json", metadata)
print("dates:", config.as_dict(), "snapshot:", metadata or "none (run by hand)")

csv_files = {
    "raw.kev": next((data_dir() / "raw").rglob("known_exploited_vulnerabilities.csv")),
    "raw.epss_scores": data_dir() / "prepared/epss_scores.csv",
    "raw.nvd_cve": data_dir() / "prepared/nvd_cve.csv",
    "raw.nvd_cvss": data_dir() / "prepared/nvd_cvss.csv",
    "raw.nvd_cpe": data_dir() / "prepared/nvd_cpe.csv",
    "raw.nvd_affected": data_dir() / "prepared/nvd_affected.csv",
}

with psycopg.connect() as connection:
    connection.execute("CREATE TEMP TABLE run_config (study_start_date date, study_end_date date, "
                       "data_end_date date, snapshot_id text, manifest_sha256 text, run_configuration text) "
                       "ON COMMIT DROP")
    connection.execute("INSERT INTO run_config VALUES (%s, %s, %s, %s, %s, %s)",
                       (config.study_start_date, config.study_end_date, config.data_end_date,
                        metadata.get("snapshot_id"), metadata.get("manifest_sha256"),
                        metadata.get("run_configuration")))
    connection.execute(Path("pipeline/1_raw_tables.sql").read_text())
    for table, path in csv_files.items():
        with connection.cursor().copy(f"COPY {table} FROM STDIN (FORMAT csv, HEADER true)") as copy:
            with open(path, "rb") as f:
                while block := f.read(1 << 20):
                    copy.write(block.replace(b"\x00", b""))  # PostgreSQL text cannot hold the NUL character
        print("loaded", table)

    connection.execute(Path("pipeline/2_measure_before.sql").read_text())
    print("measured the raw tables")
    connection.execute(Path("pipeline/3_clean.sql").read_text())
    print("built the clean tables")
    connection.execute(Path("pipeline/4_measure_after.sql").read_text())
    print("measured the clean tables")
    connection.execute(Path("pipeline/5_checks.sql").read_text())

    measures = connection.execute(
        "SELECT table_name, column_name, measure, before_cleaning, after_cleaning, cleaning "
        "FROM dq.before_after ORDER BY table_name, column_name, measure"
    ).fetchall()
    print(f"\n{'table':<16} {'column':<42} {'measure':<26} {'before':>8} {'after':>28}  cleaning")
    for table, column, measure, before, after, cleaning in measures:
        print(f"{table:<16} {column:<42} {measure:<26} {before:>8} {after:>28}  {cleaning}")

    log = connection.execute(
        "SELECT * FROM dq.quality_log "
        "ORDER BY array_position(ARRAY['critical', 'warning', 'info'], severity), table_name, check_name"
    ).fetchall()
    print(f"\n{'table':<22} {'check':<48} {'severity':<8} {'checked':>10} {'failed':>9}  action")
    for table, check, severity, checked, failed, action in log:
        print(f"{table:<22} {check:<48} {severity:<8} {checked:>10,} {failed:>9,}  {action}")
    if any(severity == "critical" and failed > 0 for _, _, severity, _, failed, _ in log):
        sys.exit("\nA critical check failed. Nothing was changed in the database.")

    results = report_dir() / "results"
    results.mkdir(parents=True, exist_ok=True)
    for table in ["before_after", "quality_log", "profile"]:
        with open(results / f"dq_{table}.csv", "wb") as f:
            with connection.cursor().copy(
                    f"COPY (SELECT * FROM dq.{table} ORDER BY 1, 2, 3) TO STDOUT (FORMAT csv, HEADER true)") as copy:
                for block in copy:
                    f.write(block)
    print("\nwrote dq_before_after.csv, dq_quality_log.csv and dq_profile.csv to", results)
