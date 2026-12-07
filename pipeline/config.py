"""Shared configuration: study dates, data folders and the S3 snapshot settings.

Environment overrides are optional for the dates; their defaults are fixed. Load .env into the
shell before running the pipeline (see .env.example).
Run `uv run python pipeline/config.py` to inspect the resolved dates.
"""
import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path
from typing import Mapping


DEFAULTS = {
    "STUDY_START_DATE": "2024-01-01",
    "STUDY_END_DATE": "2026-10-31",
    "DATA_END_DATE": "2026-11-19",
}

# A snapshot ID is one folder name: letters, digits, ".", "_" and "-", starting with a letter or digit.
SNAPSHOT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


@dataclass(frozen=True)
class DateConfig:
    study_start_date: date
    study_end_date: date
    data_end_date: date

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None,
                 defaults: Mapping[str, str] = DEFAULTS) -> "DateConfig":
        """Unset or blank variables take `defaults` (the fixed defaults, or a snapshot's recorded dates)."""
        env = os.environ if environ is None else environ
        values = {key: env.get(key, "").strip() or defaults[key] for key in DEFAULTS}
        resolved = {}
        explicit_today = None
        for key, value in values.items():
            if value.lower() == "today" and key != "STUDY_START_DATE":
                # The clock is read only when an end date explicitly requests it.
                if explicit_today is None:
                    explicit_today = date.today()
                resolved[key] = explicit_today
                continue
            try:
                if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                    raise ValueError
                resolved[key] = date.fromisoformat(value)
            except ValueError:
                allowed = "YYYY-MM-DD" + (" or 'today'" if key != "STUDY_START_DATE" else "")
                raise ValueError(f"{key} must be {allowed}; got {value!r}") from None
        if not resolved["STUDY_START_DATE"] <= resolved["STUDY_END_DATE"] <= resolved["DATA_END_DATE"]:
            raise ValueError("Dates must satisfy STUDY_START_DATE <= STUDY_END_DATE <= DATA_END_DATE")
        return cls(*(resolved[key] for key in DEFAULTS))

    def as_dict(self) -> dict[str, str]:
        return {key: value.isoformat() for key, value in asdict(self).items()}

    def check_prepared(self, path: Path, metadata: Mapping | None = None) -> None:
        """Stop if the prepared files were made for other dates or another snapshot."""
        if not path.exists():
            raise ValueError("Prepared date configuration is missing; rerun pipeline/prepare.py")
        prepared = json.loads(path.read_text())
        if {key: prepared.get(key) for key in self.as_dict()} != self.as_dict():
            raise ValueError("Dates differ from the prepared files; rerun pipeline/prepare.py with these dates")
        if {key: value for key, value in prepared.items() if key not in self.as_dict()} != dict(metadata or {}):
            raise ValueError("The snapshot differs from the prepared files; rerun pipeline/prepare.py")


@dataclass(frozen=True)
class SnapshotConfig:
    """Where snapshots live: s3://<bucket>/<prefix>/<snapshot_id>/."""
    bucket: str
    prefix: str
    snapshot_id: str

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "SnapshotConfig":
        env = os.environ if environ is None else environ
        bucket = env.get("CYBERAWARE_S3_BUCKET", "").strip()
        prefix = env.get("CYBERAWARE_SNAPSHOT_PREFIX", "").strip().strip("/") or "snapshots"
        snapshot_id = env.get("CYBERAWARE_SNAPSHOT_ID", "").strip()
        problems = []
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
            problems.append(f"CYBERAWARE_S3_BUCKET must be an S3 bucket name; got {bucket!r}")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*", prefix):
            problems.append(f"CYBERAWARE_SNAPSHOT_PREFIX must be folder names joined by '/'; got {prefix!r}")
        if not SNAPSHOT_ID.fullmatch(snapshot_id):
            problems.append("CYBERAWARE_SNAPSHOT_ID must name the snapshot (letters, digits, '.', '_' and '-'); "
                            f"got {snapshot_id!r}")
        if problems:
            raise ValueError("; ".join(problems))
        return cls(bucket, prefix, snapshot_id)

    def key(self, name: str) -> str:
        return f"{self.prefix}/{self.snapshot_id}/{name}"


# The folders the steps read and write. pipeline/manage.py points them at one snapshot's
# working folder; a step run by hand uses data/ and report/ as before.
def data_dir() -> Path:
    return Path(os.environ.get("CYBERAWARE_DATA_DIR") or "data")


def report_dir() -> Path:
    return Path(os.environ.get("CYBERAWARE_REPORT_DIR") or "report")


def run_metadata() -> dict:
    """Snapshot ID, manifest SHA-256 and run configuration passed by manage.py; empty for a step run by hand."""
    return json.loads(os.environ.get("CYBERAWARE_RUN_METADATA") or "{}")


if __name__ == "__main__":
    print(json.dumps(DateConfig.from_env().as_dict(), indent=2))
