"""Tests of pipeline/manage.py and the steps it drives.

S3 is a temporary folder behind tests/fake_aws.py, the publishers are mocked, and `claude` is a
stand-in that fails if called. No test uses the network, the team's bucket or a shared database.
DatabaseIntegrationTests run only when CYBERAWARE_TEST_DSN names a disposable PostgreSQL
database: they create, and then drop, one more database with a random name on that server.
"""
import hashlib
import io
import json
import os
import runpy
import secrets
import sys
import tempfile
import unittest
import urllib.error
from datetime import date
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))
import manage  # noqa: E402
from config import SnapshotConfig  # noqa: E402

DATES = {"study_start_date": "2024-02-28", "study_end_date": "2024-02-29", "data_end_date": "2024-03-01"}
FILES = {
    "kev/known_exploited_vulnerabilities.csv": b"cveID,dateAdded\n",
    "nvd/nvdcve-2.0-2024.json.gz": b"nvd 2024",
    "epss/epss_scores-2024-02-28.csv.gz": b"epss day 1",
    "epss/epss_scores-2024-02-29.csv.gz": b"epss day 2",
    "llm/llm_answers.csv": b"cve_id,input,vendor,product,model\nCVE-2024-0001,description only,acme,widget,haiku\n",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Response(io.BytesIO):
    """What urllib.request.urlopen returns: bytes and headers."""
    headers = {"Last-Modified": "Fri, 01 Mar 2024 00:00:00 GMT", "ETag": '"abc"'}


class Project(unittest.TestCase):
    """A temporary project: snapshots and report folders, a fake bucket, fake aws and claude on PATH."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.store = self.tmp / "s3"
        (self.store / "test-bucket").mkdir(parents=True)
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        (bin_dir / "aws").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{ROOT / "tests/fake_aws.py"}" "$@"\n')
        (bin_dir / "claude").write_text("#!/bin/sh\necho 'claude must not be called in tests' >&2\nexit 1\n")
        for tool in bin_dir.iterdir():
            tool.chmod(0o755)
        env = {key: value for key, value in os.environ.items()
               if key not in ("STUDY_START_DATE", "STUDY_END_DATE", "DATA_END_DATE") and not key.startswith("CYBERAWARE_")}
        env.update(PATH=f"{bin_dir}:{os.environ['PATH']}", FAKE_S3_DIR=str(self.store), PGDATABASE="cyberaware_test",
                   CYBERAWARE_S3_BUCKET="test-bucket", CYBERAWARE_SNAPSHOT_ID="snap-1")
        for patcher in (patch.dict(os.environ, env, clear=True),
                        patch.object(manage, "SNAPSHOTS", self.tmp / "snapshots"),
                        patch.object(manage, "REPORT", self.tmp / "report"),
                        patch.object(manage, "check_database", return_value=False)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.cfg = SnapshotConfig.from_env()
        self.work = self.tmp / "snapshots" / "snap-1"

    def put(self, key, data, checksum=True):
        target = self.store / "test-bucket" / key
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if checksum:
            import base64
            sidecar = self.store / ".checksums" / "test-bucket" / key
            sidecar.parent.mkdir(parents=True, exist_ok=True)
            sidecar.write_text(base64.b64encode(hashlib.sha256(data).digest()).decode())

    def object(self, key):
        return (self.store / "test-bucket" / key).read_bytes()

    def snapshot(self, files=FILES, snapshot_id="snap-1", dates=DATES):
        """Put a complete snapshot in the fake bucket and return its manifest."""
        manifest = {"format": 1, "snapshot_id": snapshot_id, "kind": "test", "dates": dates,
                    "coverage": {"first_day": dates["study_start_date"], "last_day": dates["data_end_date"],
                                 "epss_days_unavailable": ["2024-03-01"]},
                    "files": [{"path": path, "source": path.split("/")[0], "size": len(data), "sha256": digest(data)}
                              for path, data in sorted(files.items())]}
        for path, data in files.items():
            self.put(f"snapshots/{snapshot_id}/files/{path}", data)
        self.put(f"snapshots/{snapshot_id}/manifest.json", json.dumps(manifest).encode())
        return manifest

    def calls(self):
        log = self.store / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def main(self, *argv):
        """Run manage.py's main; returns (exit code, stderr)."""
        with patch("sys.stderr", new_callable=io.StringIO) as stderr, patch("sys.stdout", new_callable=io.StringIO):
            code = manage.main(list(argv))
        return code, stderr.getvalue()


class SnapshotSelectionTests(Project):
    def test_settings_are_validated(self):
        for env in ({"CYBERAWARE_S3_BUCKET": "test-bucket"},
                    {"CYBERAWARE_S3_BUCKET": "test-bucket", "CYBERAWARE_SNAPSHOT_ID": "../other"},
                    {"CYBERAWARE_S3_BUCKET": "test-bucket", "CYBERAWARE_SNAPSHOT_ID": "a/b"},
                    {"CYBERAWARE_S3_BUCKET": "Bad_Bucket", "CYBERAWARE_SNAPSHOT_ID": "snap-1"},
                    {"CYBERAWARE_S3_BUCKET": "test-bucket", "CYBERAWARE_SNAPSHOT_ID": "snap-1",
                     "CYBERAWARE_SNAPSHOT_PREFIX": "a/../b"}):
            with self.subTest(env=env), self.assertRaises(ValueError):
                SnapshotConfig.from_env(env)
        cfg = SnapshotConfig.from_env({"CYBERAWARE_S3_BUCKET": "test-bucket", "CYBERAWARE_SNAPSHOT_ID": "snap-1"})
        self.assertEqual(cfg.key("manifest.json"), "snapshots/snap-1/manifest.json")

    def test_setup_restores_only_the_selected_snapshot(self):
        manifest = self.snapshot()
        self.snapshot({"nvd/nvdcve-2.0-2024.json.gz": b"another version"}, snapshot_id="snap-2")
        self.put("snapshots/snap-1/files/epss/epss_scores-2024-03-01.csv.gz", b"not in the manifest")
        code, error = self.main("setup", "--mode", "reproduce")
        self.assertEqual(code, 0, error)
        self.assertEqual(manage.listing(self.work / "raw"), sorted(FILES))
        self.assertFalse(any("snap-2" in call for call in self.calls()))
        state = json.loads((self.work / "setup.json").read_text())
        self.assertEqual(state["manifest_sha256"], digest(json.dumps(manifest).encode()))
        self.assertTrue(state["completed_at"])

    def test_missing_manifest_fails_clearly(self):
        for path, data in FILES.items():  # files without a manifest: an interrupted upload
            self.put(f"snapshots/snap-1/files/{path}", data)
        code, error = self.main("setup", "--mode", "reproduce")
        self.assertEqual(code, 1)
        self.assertIn("manifest.json does not exist", error)
        self.assertIn("uploaded last", error)
        self.assertFalse((self.work / "raw").exists())

    def test_manifest_of_another_snapshot_is_rejected(self):
        self.snapshot()
        manifest = json.loads(self.object("snapshots/snap-1/manifest.json"))
        self.put("snapshots/snap-1/manifest.json", json.dumps({**manifest, "snapshot_id": "snap-2"}).encode())
        code, error = self.main("setup", "--mode", "reproduce")
        self.assertEqual(code, 1)
        self.assertIn("describes snapshot 'snap-2'", error)

    def test_manifest_paths_cannot_leave_the_working_folder(self):
        self.snapshot({"../../outside.txt": b"x", **FILES})
        code, error = self.main("setup", "--mode", "reproduce")
        self.assertEqual(code, 1)
        self.assertIn("unsafe file paths such as ['../../outside.txt']", error)
        self.assertFalse((self.tmp / "snapshots/outside.txt").exists())

    def test_changed_manifest_is_detected(self):
        self.snapshot()
        self.assertEqual(self.main("setup", "--mode", "reproduce")[0], 0)
        manifest = json.loads(self.object("snapshots/snap-1/manifest.json"))
        self.put("snapshots/snap-1/manifest.json", json.dumps({**manifest, "kind": "changed"}).encode())
        code, error = self.main("setup", "--mode", "reproduce")
        self.assertEqual(code, 1)
        self.assertIn("differs from", error)


class HashAndStaleFileTests(Project):
    def test_local_files_are_verified_before_reuse(self):
        manifest = self.snapshot()
        manage.restore_files(self.cfg, self.work, manifest)
        raw = self.work / "raw"
        (raw / "nvd/nvdcve-2.0-2024.json.gz").write_bytes(b"nvd 2025")  # same size, other bytes
        (raw / "nvd/nvdcve-2.0-2023.json.gz").write_bytes(b"from another snapshot")
        (raw / "epss/epss_scores-2024-02-28.csv.gz.part").write_bytes(b"unfinished")
        before = len(self.calls())
        manage.restore_files(self.cfg, self.work, manifest)
        downloads = [call for call in self.calls()[before:] if call.startswith("s3 cp")]
        self.assertEqual(len(downloads), 1)
        self.assertIn("nvdcve-2.0-2024.json.gz", downloads[0])
        manage.check_inputs(manifest, raw)
        aside = sorted(p.name for p in (self.work / "set_aside").rglob("*") if p.is_file())
        self.assertEqual(aside, ["nvdcve-2.0-2023.json.gz", "nvdcve-2.0-2024.json.gz"])

    def test_reuse_local_copies_only_matching_files(self):
        manifest = self.snapshot()
        local = self.tmp / "local_raw"
        for path, data in FILES.items():
            (local / path).parent.mkdir(parents=True, exist_ok=True)
            (local / path).write_bytes(data)
        (local / "kev/known_exploited_vulnerabilities.csv").write_bytes(b"a newer KEV file")
        manage.restore_files(self.cfg, self.work, manifest, reuse=local)
        downloads = [call for call in self.calls() if call.startswith("s3 cp")]
        self.assertEqual(len(downloads), 1)
        self.assertIn("known_exploited_vulnerabilities.csv", downloads[0])
        manage.check_inputs(manifest, self.work / "raw")

    def test_missing_archived_file_fails(self):
        manifest = self.snapshot()
        (self.store / "test-bucket/snapshots/snap-1/files/epss/epss_scores-2024-02-29.csv.gz").unlink()
        with self.assertRaisesRegex(manage.Failure, "lists epss/epss_scores-2024-02-29.csv.gz, but .* does not exist"):
            manage.restore_files(self.cfg, self.work, manifest)

    def test_corrupt_archived_file_fails_and_is_not_kept(self):
        manifest = self.snapshot()
        self.put("snapshots/snap-1/files/nvd/nvdcve-2.0-2024.json.gz", b"tampered")
        with self.assertRaisesRegex(manage.Failure, "does not match the size and SHA-256"):
            manage.restore_files(self.cfg, self.work, manifest)
        self.assertFalse((self.work / "raw/nvd/nvdcve-2.0-2024.json.gz").exists())
        self.assertFalse((self.work / "raw/nvd/nvdcve-2.0-2024.json.gz.part").exists())

    def test_run_refuses_stale_inputs_before_any_step(self):
        self.snapshot()
        self.assertEqual(self.main("setup", "--mode", "reproduce")[0], 0)
        (self.work / "raw/epss/epss_scores-2024-03-01.csv.gz").write_bytes(b"stale")
        with patch.object(manage, "run_stages") as stages:
            code, error = self.main("run", "--mode", "reproduce")
        self.assertEqual(code, 1)
        self.assertIn("not in the manifest: epss/epss_scores-2024-03-01.csv.gz", error)
        stages.assert_not_called()

    def test_run_requires_completed_setup(self):
        with patch.object(manage, "run_stages") as stages:
            code, error = self.main("run", "--mode", "reproduce")
        self.assertEqual(code, 1)
        self.assertIn("setup --mode reproduce has not completed", error)
        stages.assert_not_called()


class DateTests(Project):
    def test_unset_dates_take_the_recorded_dates_without_reading_the_clock(self):
        with patch("config.date", wraps=date) as clock:
            clock.today.side_effect = AssertionError("Unexpected clock access")
            dates, configuration = manage.resolve_dates(DATES, {"first_day": "2024-02-28", "last_day": "2024-03-01"})
        self.assertEqual((dates.as_dict(), configuration), (DATES, "exact"))

    def test_other_dates_need_subset_and_must_lie_in_the_coverage(self):
        coverage = {"first_day": "2024-02-28", "last_day": "2024-03-01"}
        with patch.dict(os.environ, {"STUDY_END_DATE": "2024-02-28"}):
            with self.assertRaisesRegex(manage.Failure, "add --subset"):
                manage.resolve_dates(DATES, coverage)
            dates, configuration = manage.resolve_dates(DATES, coverage, subset=True)
            self.assertEqual((dates.study_end_date, configuration), (date(2024, 2, 28), "subset"))
        for values in ({"DATA_END_DATE": "2024-03-02"}, {"STUDY_START_DATE": "2024-02-27"},
                       {"STUDY_END_DATE": "today", "DATA_END_DATE": "today"}):
            with self.subTest(values=values), patch.dict(os.environ, values), \
                    self.assertRaisesRegex(manage.Failure, "within the snapshot's coverage"):
                manage.resolve_dates(DATES, coverage, subset=True)

    def test_run_passes_literal_dates_and_run_metadata(self):
        manifest = self.snapshot()
        self.assertEqual(self.main("setup", "--mode", "reproduce")[0], 0)
        for argv, values, configuration in ((["run", "--mode", "reproduce"], {}, "exact"),
                                            (["run", "--mode", "reproduce", "--subset"],
                                             {"STUDY_END_DATE": "2024-02-28"}, "subset")):
            with self.subTest(configuration), patch.dict(os.environ, values), \
                    patch.object(manage, "run_stages") as stages:
                self.assertEqual(self.main(*argv)[0], 0)
            env = stages.call_args.args[0]
            self.assertEqual(env["STUDY_START_DATE"], "2024-02-28")
            self.assertEqual(env["CYBERAWARE_LLM_CALLS"], "0")
            self.assertEqual(env["CYBERAWARE_DATA_DIR"], str(self.work))
            self.assertEqual(json.loads(env["CYBERAWARE_RUN_METADATA"]), {
                "snapshot_id": "snap-1", "manifest_sha256": digest(json.dumps(manifest).encode()),
                "run_configuration": configuration})


class DownloadTests(Project):
    def download(self, urls, missing=(), reuse=None):
        def open_url(request, **kwargs):
            urls.append(request.full_url)
            if any(day in request.full_url for day in missing):
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
            return Response(f"{request.full_url} at call {len(urls)}".encode())

        env = {"CYBERAWARE_DATA_DIR": str(self.work), "STUDY_START_DATE": "2024-02-28",
               "STUDY_END_DATE": "2024-02-29", "DATA_END_DATE": "2024-03-01"}
        if reuse:
            env["CYBERAWARE_REUSE_EPSS_FROM"] = str(reuse)
        with patch.dict(os.environ, env), patch("urllib.request.urlopen", side_effect=open_url), \
                patch("sys.stdout", new_callable=io.StringIO):
            runpy.run_path(str(ROOT / "pipeline/download.py"), run_name="__main__")
        return json.loads((self.work / "retrieval.json").read_text())

    def test_nvd_and_kev_are_downloaded_again_and_retrieval_is_recorded(self):
        first = self.download(urls := [], missing=["2024-03-01"])
        self.assertEqual(len(urls), 1 + 23 + 3)
        self.assertEqual(first["epss_days_unavailable"], ["2024-03-01"])
        entry = next(e for e in first["files"] if e["path"] == "kev/known_exploited_vulnerabilities.csv")
        self.assertEqual(entry["url"], "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv")
        self.assertEqual(entry["sha256"], digest((self.work / "raw" / entry["path"]).read_bytes()))
        self.assertTrue(entry["retrieved_at"].endswith("+00:00"))
        self.assertEqual(entry["last_modified"], "Fri, 01 Mar 2024 00:00:00 GMT")
        second = self.download(urls := [])
        # NVD and KEV again although their names exist; EPSS days already here are kept; the missing day is retried.
        self.assertEqual(sum("nvdcve" in url for url in urls), 23)
        self.assertEqual(sum("known_exploited" in url for url in urls), 1)
        self.assertEqual([url.rsplit("/", 1)[1] for url in urls if "epss" in url], ["epss_scores-2024-03-01.csv.gz"])
        kev = (self.work / "raw/kev/known_exploited_vulnerabilities.csv").read_bytes()
        self.assertIn(b"at call 1", kev)  # the new copy, not the old one
        self.assertEqual(second["epss_days_unavailable"], [])

    def test_epss_files_are_reused_only_from_an_explicit_verified_snapshot(self):
        old = self.tmp / "snapshots/old"
        good, bad = b"old epss day 1", b"old epss day 2"
        files = [{"path": "epss/2024/epss_scores-2024-02-28.csv.gz", "source": "epss", "size": len(good),
                  "sha256": digest(good), "url": "https://example/old1", "retrieved_at": "2024-03-01T00:00:00+00:00"},
                 {"path": "epss/2024/epss_scores-2024-02-29.csv.gz", "source": "epss", "size": len(bad),
                  "sha256": digest(bad), "url": "https://example/old2", "retrieved_at": "2024-03-01T00:00:00+00:00"}]
        (old / "raw/epss/2024").mkdir(parents=True)
        (old / "raw/epss/2024/epss_scores-2024-02-28.csv.gz").write_bytes(good)
        (old / "raw/epss/2024/epss_scores-2024-02-29.csv.gz").write_bytes(b"changed on disk")
        (old / "manifest.json").write_text(json.dumps({"snapshot_id": "old", "files": files}))
        ledger = self.download(urls := [], reuse=old)
        self.assertEqual([url.rsplit("/", 1)[1] for url in urls if "epss" in url],
                         ["epss_scores-2024-02-29.csv.gz", "epss_scores-2024-03-01.csv.gz"])
        reused = next(e for e in ledger["files"] if e["path"] == "epss/epss_scores-2024-02-28.csv.gz")
        self.assertEqual((reused["reused_from"], reused["url"], reused["retrieved_at"]),
                         ("old", "https://example/old1", "2024-03-01T00:00:00+00:00"))
        without = self.tmp / "other"
        with patch.object(self, "work", without):
            self.download(urls := [])
        self.assertEqual(sum("epss" in url for url in urls), 3)  # no reuse unless asked

    def test_download_refuses_a_folder_with_unrecorded_files(self):
        (self.work / "raw/nvd").mkdir(parents=True)
        (self.work / "raw/nvd/nvdcve-2.0-2024.json.gz").write_bytes(b"from somewhere else")
        with patch("urllib.request.urlopen") as request, self.assertRaisesRegex(SystemExit, "did not record"):
            self.download([])
        request.assert_not_called()


class RefreshAndPublishTests(Project):
    def write_refresh(self):
        """A refresh working folder after a successful run: raw files and the final manifest."""
        for path, data in FILES.items():
            (self.work / "raw" / path).parent.mkdir(parents=True, exist_ok=True)
            (self.work / "raw" / path).write_bytes(data)
        manifest = {"format": 1, "snapshot_id": "snap-1", "kind": "refresh", "dates": DATES,
                    "files": [{"path": path, "size": len(data), "sha256": digest(data)} for path, data in FILES.items()]}
        manage.write_json(self.work / "manifest.json", manifest)
        manage.write_json(self.work / "setup.json", {"mode": "refresh", "snapshot_id": "snap-1", "dates": DATES,
                                                    "completed_at": "now", "published": False})

    def puts(self):
        return [call.split("--key ")[1].split(" ")[0] for call in self.calls() if call.startswith("s3api put-object")]

    def test_publish_uploads_the_manifest_last_and_retries_safely(self):
        self.write_refresh()
        with patch.object(manage, "record_published"):
            self.assertEqual(self.main("publish")[0], 0)
            self.assertEqual(self.puts()[-1], "snapshots/snap-1/manifest.json")
            self.assertEqual(len(self.puts()), len(FILES) + 1)
            # An interrupted upload: the manifest and one file never arrived.
            (self.store / "test-bucket/snapshots/snap-1/manifest.json").unlink()
            (self.store / "test-bucket/snapshots/snap-1/files/llm/llm_answers.csv").unlink()
            before = len(self.puts())
            code, error = self.main("publish")
            self.assertEqual(code, 0, error)
            self.assertEqual(self.puts()[-1], "snapshots/snap-1/manifest.json")
            # An identical retry of a complete snapshot uploads nothing.
            before = len(self.puts())
            self.assertEqual(self.main("publish")[0], 0)
            self.assertEqual(len(self.puts()), before)
        self.assertTrue(json.loads((self.work / "setup.json").read_text())["published"])

    def test_publish_never_overwrites_different_content(self):
        self.write_refresh()
        self.put("snapshots/snap-1/files/nvd/nvdcve-2.0-2024.json.gz", b"other bytes")
        with patch.object(manage, "record_published"):
            code, error = self.main("publish")
        self.assertEqual(code, 1)
        self.assertIn("already exists with other (or unverifiable) content", error)
        self.assertEqual(self.object("snapshots/snap-1/files/nvd/nvdcve-2.0-2024.json.gz"), b"other bytes")
        self.assertFalse((self.store / "test-bucket/snapshots/snap-1/manifest.json").exists())

    def test_publish_refuses_an_existing_snapshot_with_another_manifest(self):
        self.write_refresh()
        self.put("snapshots/snap-1/manifest.json", b'{"snapshot_id": "snap-1"}')
        with patch.object(manage, "record_published"):
            code, error = self.main("publish")
        self.assertEqual(code, 1)
        self.assertIn("different manifest", error)
        self.assertEqual(self.puts(), [])

    def test_refresh_setup_needs_a_new_snapshot_id(self):
        self.snapshot()
        with patch.object(manage, "run_stages") as stages:
            code, error = self.main("setup", "--mode", "refresh")
        self.assertEqual(code, 1)
        self.assertIn("already exists", error)
        stages.assert_not_called()

    def test_refresh_setup_records_dates_retrieval_and_seeded_answers(self):
        old = self.tmp / "snapshots/old"
        cache = FILES["llm/llm_answers.csv"]
        (old / "raw/llm").mkdir(parents=True)
        (old / "raw/llm/llm_answers.csv").write_bytes(cache)
        manage.write_json(old / "manifest.json", {"snapshot_id": "old", "files": [
            {"path": "llm/llm_answers.csv", "size": len(cache), "sha256": digest(cache)}]})
        manage.write_json(old / "setup.json", {"mode": "reproduce", "completed_at": "then"})

        def fake_download(env, stages):
            self.assertEqual(stages, ["download"])
            self.assertEqual((env["STUDY_START_DATE"], env["DATA_END_DATE"]), ("2024-02-28", "2024-03-01"))
            manage.write_json(self.work / "retrieval.json", {"started_at": "t0", "finished_at": "t1",
                                                             "epss_days_unavailable": ["2024-03-01"], "files": []})

        dates = {"STUDY_START_DATE": "2024-02-28", "STUDY_END_DATE": "2024-02-29", "DATA_END_DATE": "2024-03-01"}
        with patch.dict(os.environ, dates), patch.object(manage, "run_stages", side_effect=fake_download):
            code, error = self.main("setup", "--mode", "refresh", "--reuse-llm-from", "old")
        self.assertEqual(code, 0, error)
        draft = json.loads((self.work / "manifest.draft.json").read_text())
        self.assertEqual((draft["dates"], draft["coverage"]["epss_days_unavailable"]), (DATES, ["2024-03-01"]))
        self.assertIn("do not recreate earlier versions", draft["retrieval"]["note"])
        self.assertEqual((self.work / "raw/llm/llm_answers.csv").read_bytes(), cache)
        state = json.loads((self.work / "setup.json").read_text())
        self.assertEqual((state["llm_seeded_from"], state["published"]), ("old", False))


class StageTests(Project):
    def test_a_failed_step_stops_the_later_steps(self):
        pipeline = self.tmp / "pipeline"
        pipeline.mkdir()
        for stage, code in (("prepare", 0), ("load", 3), ("transform", 0), ("analyze", 0)):
            (pipeline / f"{stage}.py").write_text(
                f"from pathlib import Path\nPath({str(self.tmp / stage)!r}).touch()\nraise SystemExit({code})\n")
        with patch.object(manage, "PIPELINE", pipeline), patch("sys.stdout", new_callable=io.StringIO):
            with self.assertRaisesRegex(manage.Failure, "step load failed \\(exit code 3\\)"):
                manage.run_stages(dict(os.environ))
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir() if p.suffix == ""),
                         ["bin", "load", "pipeline", "prepare", "s3"])

    def test_run_returns_an_error_when_a_step_fails(self):
        self.snapshot()
        self.assertEqual(self.main("setup", "--mode", "reproduce")[0], 0)
        with patch.object(manage, "run_stages", side_effect=manage.Failure("step load failed (exit code 3)")):
            code, error = self.main("run", "--mode", "reproduce")
        self.assertEqual(code, 1)
        self.assertIn("step load failed", error)


class TransformTests(unittest.TestCase):
    """transform.py in reproduce mode: no LLM call, and a missing answer stops it."""

    def run_transform(self, cache):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        answers = Path(folder.name) / "raw/llm/llm_answers.csv"
        answers.parent.mkdir(parents=True)
        answers.write_bytes(cache)
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.execute.return_value.fetchall.return_value = [
            ("CVE-2024-0001", "description only", None, "text"), ("CVE-2024-0002", "reporter names", "x", "text")]
        cwd = os.getcwd()
        os.chdir(ROOT)
        self.addCleanup(os.chdir, cwd)
        with patch.dict(os.environ, {"CYBERAWARE_DATA_DIR": folder.name, "CYBERAWARE_LLM_CALLS": "0"}), \
                patch("psycopg.connect", return_value=connection), \
                patch("subprocess.Popen", side_effect=AssertionError("LLM called")) as llm, \
                patch("sys.stdout", new_callable=io.StringIO):
            try:
                runpy.run_path(str(ROOT / "pipeline/transform.py"), run_name="__main__")
            finally:
                llm.assert_not_called()

    def test_missing_answer_stops_without_calling_the_llm(self):
        with self.assertRaisesRegex(SystemExit, "1 of 2 LLM requests have no answer"):
            self.run_transform(FILES["llm/llm_answers.csv"])

    def test_complete_cache_builds_without_calling_the_llm(self):
        self.run_transform(FILES["llm/llm_answers.csv"] + b"CVE-2024-0002,reporter names,x,y,haiku\n")


class CompareAndArchiveTests(Project):
    def test_compare_ignores_row_order_and_reports_differences(self):
        a, b = self.tmp / "a", self.tmp / "b"
        a.mkdir()
        b.mkdir()
        (a / "q1.csv").write_text("x,y\n1,2\n3,4\n")
        (b / "q1.csv").write_text("x,y\n3,4\n1,2\n")
        self.assertEqual(manage.compare(a, b), [])
        (b / "q1.csv").write_text("x,y\n3,4\n1,5\n")
        (b / "q2.csv").write_text("x\n")
        differences = manage.compare(a, b)
        self.assertEqual(len(differences), 2)
        self.assertTrue(differences[0].startswith(f"q2.csv: only in {b}"))
        self.assertIn("q1.csv: 1 rows only in A, 1 only in B", differences[1])

    def test_archive_records_no_invented_provenance(self):
        source = self.tmp / "existing_raw"
        files = {**FILES, **{f"nvd/nvdcve-2.0-{year}.json.gz": b"old year" for year in range(2002, 2024)}}
        for path, data in files.items():
            (source / path).parent.mkdir(parents=True, exist_ok=True)
            (source / path).write_bytes(data)
        from config import DateConfig
        dates = DateConfig.from_env({}, {key.upper(): value for key, value in DATES.items()})
        manifest = manage.archive_manifest("snap-1", source, dates)
        self.assertEqual(manifest["kind"], "archive")
        self.assertTrue(all(entry["retrieved_at"] is None and "url" not in entry for entry in manifest["files"]))
        self.assertEqual(manifest["coverage"]["epss_days_unavailable"], ["2024-03-01"])
        self.assertIn("did not download them", manifest["retrieval"]["note"])
        self.assertEqual(manifest["llm_answers"]["answers"], 1)
        (source / "llm/llm_answers.csv").unlink()
        with self.assertRaisesRegex(manage.Failure, "no LLM answers"):
            manage.archive_manifest("snap-1", source, dates)


class DatabaseSetupTests(unittest.TestCase):
    """Database checks with a mocked server."""

    def server(self, exists, may_create=True):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.info.user = "student"
        answers = {"pg_database": (1,) if exists else None, "pg_roles": (may_create,)}
        connection.execute.side_effect = lambda query, *args: MagicMock(fetchone=MagicMock(
            return_value=next((value for key, value in answers.items() if key in str(query)), None)))
        return connection

    def test_existing_database_is_left_alone(self):
        connection = self.server(exists=True)
        with patch.dict(os.environ, {"PGDATABASE": "cyberaware"}), patch("psycopg.connect", return_value=connection):
            self.assertFalse(manage.check_database())
            self.assertFalse(manage.create_database("cyberaware"))
        self.assertFalse(any("CREATE" in str(call.args[0]) or "DROP" in str(call.args[0])
                             for call in connection.execute.call_args_list))

    def test_absent_database_is_created_with_a_quoted_identifier(self):
        from psycopg import sql
        connection = self.server(exists=False)
        with patch.dict(os.environ, {"PGDATABASE": 'odd"name'}), patch("psycopg.connect", return_value=connection), \
                patch("sys.stdout", new_callable=io.StringIO):
            self.assertTrue(manage.check_database())
            self.assertTrue(manage.create_database('odd"name'))
        statement = connection.execute.call_args_list[-1].args[0]
        self.assertIsInstance(statement, sql.Composed)
        self.assertEqual(statement.as_string(None), 'CREATE DATABASE "odd""name"')

    def test_absent_database_without_permission_is_explained(self):
        with patch.dict(os.environ, {"PGDATABASE": "cyberaware"}), \
                patch("psycopg.connect", return_value=self.server(exists=False, may_create=False)):
            with self.assertRaisesRegex(manage.Failure, "may not create databases"):
                manage.check_database()

    def test_unset_database_is_explained(self):
        with patch.dict(os.environ, {"PGDATABASE": ""}), self.assertRaisesRegex(manage.Failure, "PGDATABASE is not set"):
            manage.check_database()


@unittest.skipUnless(os.environ.get("CYBERAWARE_TEST_DSN"), "Set CYBERAWARE_TEST_DSN to a disposable PostgreSQL database")
class DatabaseIntegrationTests(unittest.TestCase):
    def test_setup_creates_a_missing_database_once(self):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict

        info = conninfo_to_dict(os.environ["CYBERAWARE_TEST_DSN"])
        name = f"cyberaware_test_{secrets.token_hex(4)}"
        env = {f"PG{key.upper()}": str(info[key]) for key in ("host", "port", "user", "password") if key in info}
        with patch.dict(os.environ, {**env, "PGDATABASE": name}), patch("sys.stdout", new_callable=io.StringIO):
            def drop():
                with psycopg.connect(dbname=manage.MAINTENANCE_DB, autocommit=True) as connection:
                    connection.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(name)))
            self.addCleanup(patch.dict(os.environ, {**env, "PGDATABASE": name})(drop))
            self.assertTrue(manage.check_database())
            self.assertTrue(manage.create_database(name))
            self.assertFalse(manage.create_database(name))  # a second setup changes nothing
            self.assertFalse(manage.check_database())


if __name__ == "__main__":
    unittest.main()
