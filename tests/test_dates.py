"""Date behavior tests; optional SQL tests require a disposable PostgreSQL database."""
import csv
import gzip
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))
from config import DEFAULTS, DateConfig


def environment(**overrides):
    return {**{key: value for key, value in os.environ.items()
               if key not in DEFAULTS and not key.startswith("CYBERAWARE_")}, **overrides}


class Response(io.BytesIO):
    headers = {}


class ConfigTests(unittest.TestCase):
    def test_defaults_never_read_clock(self):
        with patch("config.date", wraps=date) as clock:
            clock.today.side_effect = AssertionError("Unexpected clock access")
            self.assertEqual(DateConfig.from_env({}).as_dict(), {
                "study_start_date": "2024-01-01", "study_end_date": "2026-10-31",
                "data_end_date": "2026-11-19",
            })
            clock.today.assert_not_called()

    def test_literal_overrides_never_read_clock(self):
        with patch("config.date", wraps=date) as clock:
            clock.today.side_effect = AssertionError("Unexpected clock access")
            config = DateConfig.from_env({"STUDY_START_DATE": "2024-02-29",
                                          "STUDY_END_DATE": "2024-02-29", "DATA_END_DATE": "2024-03-01"})
            self.assertEqual(config.study_start_date, date(2024, 2, 29))
            clock.today.assert_not_called()

    def test_today_is_explicit_and_resolves_once(self):
        with patch("config.date", wraps=date) as clock:
            clock.today.return_value = date(2027, 5, 10)
            config = DateConfig.from_env({"STUDY_END_DATE": " Today ", "DATA_END_DATE": "today"})
            self.assertEqual(config.study_end_date, date(2027, 5, 10))
            self.assertEqual(config.data_end_date, config.study_end_date)
            clock.today.assert_called_once_with()

    def test_data_end_today_leaves_study_end_fixed(self):
        with patch("config.date", wraps=date) as clock:
            clock.today.return_value = date(2027, 5, 10)
            config = DateConfig.from_env({"DATA_END_DATE": "today"})
            self.assertEqual(config.study_end_date, date(2026, 10, 31))
            self.assertEqual(config.data_end_date, date(2027, 5, 10))

    def test_blank_overrides_use_defaults(self):
        self.assertEqual(DateConfig.from_env({key: " " for key in DEFAULTS}), DateConfig.from_env({}))

    def test_invalid_dates_and_order_are_rejected(self):
        for values in ({"STUDY_START_DATE": "today"}, {"STUDY_START_DATE": "2024-02-30"},
                       {"STUDY_START_DATE": "20240101"}, {"STUDY_END_DATE": "yesterday"},
                       {"STUDY_START_DATE": "2027-01-01"}, {"STUDY_END_DATE": "2026-11-20"},
                       {"DATA_END_DATE": "2026-10-30"}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                DateConfig.from_env(values)

    def test_prepared_dates_must_match(self):
        config = DateConfig.from_env({})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "run_config.json"
            with self.assertRaisesRegex(ValueError, "missing"):
                config.check_prepared(path)
            path.write_text(json.dumps(config.as_dict()))
            config.check_prepared(path)
            changed = DateConfig.from_env({"STUDY_START_DATE": "2025-01-01"})
            with self.assertRaisesRegex(ValueError, "differ"):
                changed.check_prepared(path)


class DownloadTests(unittest.TestCase):
    def test_download_range_is_inclusive_and_fixed(self):
        urls = []

        def open_url(request, **kwargs):
            urls.append(request.full_url)
            return Response(b"test payload")

        config = DateConfig.from_env({"STUDY_START_DATE": "2024-02-28",
                                      "STUDY_END_DATE": "2024-02-29", "DATA_END_DATE": "2024-03-01"})
        with tempfile.TemporaryDirectory() as tmp, patch("config.DateConfig.from_env", return_value=config), \
                patch.dict(os.environ, {"CYBERAWARE_DATA_DIR": tmp}), \
                patch("urllib.request.urlopen", side_effect=open_url), patch("sys.stdout", new_callable=io.StringIO):
            runpy.run_path(str(ROOT / "pipeline/download.py"), run_name="__main__")
        epss = [url.rsplit("/", 1)[1] for url in urls if "epss_scores-" in url]
        self.assertEqual(epss, ["epss_scores-2024-02-28.csv.gz", "epss_scores-2024-02-29.csv.gz",
                                "epss_scores-2024-03-01.csv.gz"])
        nvd = [url for url in urls if "nvdcve-2.0-" in url]
        self.assertEqual(len(nvd), 23)
        self.assertTrue(nvd[0].endswith("2002.json.gz"))
        self.assertTrue(nvd[-1].endswith("2024.json.gz"))

    def test_invalid_configuration_fails_before_network(self):
        with patch.dict(os.environ, environment(STUDY_END_DATE="invalid"), clear=True), \
                patch("urllib.request.urlopen") as request:
            with self.assertRaises(ValueError):
                runpy.run_path(str(ROOT / "pipeline/download.py"), run_name="__main__")
            request.assert_not_called()


class PrepareTests(unittest.TestCase):
    def test_preparation_filters_existing_files_and_records_inclusive_dates(self):
        dates = ["2024-02-27T23:59:59", "2024-02-28T00:00:00", "2024-02-29T23:59:59",
                 "2024-03-01T23:59:59", "2024-03-02T00:00:00"]
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "data/raw"
            raw.mkdir(parents=True)
            # An old CVE-number year must not hide a publication inside the configured window.
            with gzip.open(raw / "nvdcve-2.0-2003.json.gz", "wt") as f:
                json.dump({"vulnerabilities": [{"cve": {"id": f"CVE-2003-{i:04}", "published": value}}
                                                for i, value in enumerate(dates, 1)]}, f)
            for day in ("2024-02-27", "2024-02-28", "2024-02-29", "2024-03-01", "2024-03-02"):
                with gzip.open(raw / f"epss_scores-{day}.csv.gz", "wt") as f:
                    f.write("#metadata\ncve,epss,percentile\nCVE-2003-0002,0.1,0.5\n")
            result = subprocess.run([sys.executable, str(ROOT / "pipeline/prepare.py")], cwd=tmp,
                                    env=environment(STUDY_START_DATE="2024-02-28", STUDY_END_DATE="2024-02-29",
                                                    DATA_END_DATE="2024-03-01"), capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            prepared = Path(tmp) / "data/prepared"
            with (prepared / "nvd_cve.csv").open() as f:
                self.assertEqual([row["cve_id"] for row in csv.DictReader(f)],
                                 ["CVE-2003-0002", "CVE-2003-0003", "CVE-2003-0004"])
            with (prepared / "epss_scores.csv").open() as f:
                self.assertEqual([row["score_date"] for row in csv.DictReader(f)],
                                 ["2024-02-28", "2024-02-29", "2024-03-01"])
            self.assertEqual(json.loads((prepared / "run_config.json").read_text()), {
                "study_start_date": "2024-02-28", "study_end_date": "2024-02-29", "data_end_date": "2024-03-01",
            })

    def test_load_rejects_stale_preparation_before_connecting(self):
        with tempfile.TemporaryDirectory() as tmp:
            prepared = Path(tmp) / "data/prepared"
            prepared.mkdir(parents=True)
            (prepared / "run_config.json").write_text(json.dumps(DateConfig.from_env({}).as_dict()))
            result = subprocess.run([sys.executable, str(ROOT / "pipeline/load.py")], cwd=tmp,
                                    env=environment(STUDY_START_DATE="2025-01-01"), capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Dates differ from the prepared files", result.stderr)


@unittest.skipUnless(os.environ.get("CYBERAWARE_TEST_DSN"), "Set CYBERAWARE_TEST_DSN to a disposable PostgreSQL database")
class SqlDateTests(unittest.TestCase):
    def test_clean_integrate_and_serve_use_saved_bounds(self):
        import psycopg

        connection = psycopg.connect(os.environ["CYBERAWARE_TEST_DSN"])
        self.addCleanup(connection.close)
        self.addCleanup(connection.rollback)
        connection.execute("CREATE TEMP TABLE run_config (study_start_date date, study_end_date date, data_end_date date, "
                           "snapshot_id text, manifest_sha256 text, run_configuration text)")
        connection.execute("INSERT INTO run_config VALUES ('2024-02-28', '2024-02-29', '2024-03-02', 'snap-1', 'abc', 'exact')")
        connection.execute((ROOT / "pipeline/1_raw_tables.sql").read_text())
        dates = ["2024-02-27T23:59:59", "2024-02-28T00:00:00", "2024-02-29T23:59:59",
                 "2024-03-01T00:00:00", "2024-03-02T23:59:59", "2024-03-03T00:00:00"]
        for i, published in enumerate(dates, 1):
            cve = f"CVE-2003-{i:04}"
            connection.execute("INSERT INTO raw.nvd_cve VALUES (%s, %s, 'Analyzed', 'Acme Widget flaw')", (cve, published))
            connection.execute("INSERT INTO raw.nvd_cvss VALUES (%s, 'nvd@nist.gov', 'Primary', '3.1', '7.5', 'HIGH')", (cve,))
            connection.execute("INSERT INTO raw.nvd_cpe VALUES (%s, 'true', 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*')", (cve,))
            connection.execute("INSERT INTO raw.nvd_affected VALUES (%s, 'Acme', 'Widget')", (cve,))
        connection.execute("INSERT INTO raw.kev (cve_id, date_added, vendor_project, product) VALUES "
                           "('CVE-2003-0001', '2024-02-01', 'Acme', 'Widget'), "
                           "('CVE-2003-0002', '2024-03-02', 'Acme', 'Widget'), "
                           "('CVE-2003-0003', '2024-03-03', 'Acme', 'Widget')")
        connection.execute("INSERT INTO raw.epss_scores VALUES "
                           "('CVE-2003-0002', '0.1', '0.5', '2024-02-29'), "
                           "('CVE-2003-0003', '0.2', '0.6', '2024-03-01'), "
                           "('CVE-2003-0003', '0.3', '0.7', '2024-03-02'), "
                           "('CVE-2003-0003', '0.4', '0.8', '2024-03-03')")
        for name in ("2_measure_before.sql", "3_clean.sql", "4_measure_after.sql", "5_checks.sql", "6_integrate.sql"):
            connection.execute((ROOT / "pipeline" / name).read_text())
        connection.execute("CREATE TABLE integrated.llm_answers (cve_id text, input text, vendor text, product text, model text)")
        connection.execute((ROOT / "pipeline/7_serve.sql").read_text())
        self.assertEqual(connection.execute("SELECT cve_id, in_population FROM clean.nvd_cve ORDER BY cve_id").fetchall(),
                         [("CVE-2003-0002", True), ("CVE-2003-0003", True),
                          ("CVE-2003-0004", False), ("CVE-2003-0005", False)])
        self.assertEqual(connection.execute("SELECT cve_id FROM clean.kev ORDER BY cve_id").fetchall(),
                         [("CVE-2003-0001",), ("CVE-2003-0002",)])
        self.assertEqual(connection.execute("SELECT max(score_date), count(*) FROM clean.epss_scores").fetchone(),
                         (date(2024, 3, 2), 3))
        self.assertEqual(connection.execute("SELECT cve_id, later_exploited FROM serve.flaw ORDER BY cve_id").fetchall(),
                         [("CVE-2003-0002", True), ("CVE-2003-0003", False)])
        self.assertEqual(connection.execute("SELECT * FROM serve.run_config").fetchone(),
                         (date(2024, 2, 28), date(2024, 2, 29), date(2024, 3, 2), "snap-1", "abc", "exact"))
        self.assertEqual(connection.execute("SELECT value FROM dq.profile WHERE measure LIKE 'records published%'").fetchone(), (2,))


if __name__ == "__main__":
    unittest.main()
