"""The pipeline's entry point: set up the inputs, then run prepare -> load -> transform -> analyze.

Run from the project root with .env loaded (set -a; source .env; set +a):

    uv run python pipeline/manage.py setup --mode reproduce   # restore snapshot CYBERAWARE_SNAPSHOT_ID from S3
    uv run python pipeline/manage.py run --mode reproduce     # build it: no downloads, no LLM calls
    uv run python pipeline/manage.py setup --mode refresh     # download a new dataset from the publishers
    uv run python pipeline/manage.py run --mode refresh       # build it, then publish it as a new snapshot
    uv run python pipeline/manage.py publish                  # retry an interrupted publication
    uv run python pipeline/manage.py archive --from data/raw  # publish files already on this laptop
    uv run python pipeline/manage.py verify --work-dir DIR    # two clean builds of a snapshot, compared
    uv run python pipeline/manage.py compare DIR_A DIR_B      # compare two folders of result CSV files

A snapshot is s3://<bucket>/<prefix>/<snapshot id>/: files/<path> for every input, and
manifest.json, uploaded last, with each file's size, SHA-256 and origin. Nothing in a snapshot is
ever overwritten. Each snapshot has a working folder, data/snapshots/<snapshot id>/, holding raw/
(the inputs, exactly the manifest's files), prepared/, setup.json and the manifest.
README.md, "Setup and runs", explains the modes.
"""
import argparse
import base64
import csv
import hashlib
import importlib.metadata
import importlib.util
import itertools
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from config import DEFAULTS, SNAPSHOT_ID, DateConfig, SnapshotConfig, data_dir, report_dir

ROOT = Path(__file__).resolve().parents[1]
PIPELINE = ROOT / "pipeline"
SNAPSHOTS = ROOT / data_dir() / "snapshots"
REPORT = ROOT / report_dir()
STAGES = ["prepare", "load", "transform", "analyze"]
LLM_CACHE = "llm/llm_answers.csv"  # the LLM answers, inside raw/ and in the manifest
# A file path in a manifest: folder and file names that do not start with "." (so no "..").
MANIFEST_PATH = re.compile(r"[A-Za-z0-9_=-][A-Za-z0-9._=-]*(/[A-Za-z0-9_=-][A-Za-z0-9._=-]*)*")
PACKAGES = ["psycopg", "ijson", "pandas", "matplotlib"]
MAINTENANCE_DB = os.environ.get("CYBERAWARE_PG_MAINTENANCE_DB") or "postgres"
REFRESH_NOTE = ("NVD and KEV are the publishers' current files at each file's retrieved_at. The date settings "
                "filter records by date; they do not recreate earlier versions of these files.")
ARCHIVE_NOTE = ("Archived from files already on disk. This tool did not download them, so it records no download "
                "addresses or times; local_modified_at is the archived copy's file modification time. "
                "epss_days_unavailable lists the days in the date range with no EPSS file in the copy.")


class Failure(Exception):
    """A problem the user can fix; printed without a traceback."""


def say(*parts):
    print("manage:", *parts, flush=True)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def matches(path, entry):
    return path.stat().st_size == entry["size"] and sha256(path) == entry["sha256"]


def read_json(path):
    return json.loads(Path(path).read_text()) if Path(path).is_file() else None


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def listing(folder):
    """Relative paths of the files under folder, without hidden files such as .DS_Store."""
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*")
                  if p.is_file() and not p.name.startswith(".")) if folder.is_dir() else []


def parallel(function, items):
    pool = ThreadPoolExecutor(8)
    try:
        return list(pool.map(function, items))
    finally:
        pool.shutdown(cancel_futures=True)  # after a failure, start nothing new


# ---------------------------------------------------------------- S3, through the AWS command line

def aws(*args):
    return subprocess.run(["aws", *args], capture_output=True, text=True)


def not_found(result):
    return any(text in result.stderr for text in ("(404)", "Not Found", "does not exist"))


def s3_url(cfg, name):
    return f"s3://{cfg.bucket}/{cfg.key(name)}"


def s3_download(cfg, name, dest):
    """Copy one object to dest; False if it does not exist."""
    result = aws("s3", "cp", s3_url(cfg, name), str(dest), "--only-show-errors")
    if result.returncode and not not_found(result):
        raise Failure(f"could not read {s3_url(cfg, name)}: {result.stderr.strip()}")
    return result.returncode == 0


def s3_checksum(cfg, name):
    """The object's SHA-256 as S3 stores it (base64): None if there is no object, '' if it has no SHA-256."""
    result = aws("s3api", "head-object", "--bucket", cfg.bucket, "--key", cfg.key(name), "--checksum-mode", "ENABLED")
    if result.returncode:
        if not_found(result):
            return None
        raise Failure(f"could not read {s3_url(cfg, name)}: {result.stderr.strip()}")
    return json.loads(result.stdout).get("ChecksumSHA256", "")


def s3_put_once(cfg, name, path, digest):
    """Upload a file only if the key is free. S3 checks the bytes against the SHA-256; an object
    already there is accepted only when its SHA-256 is the same."""
    checksum = base64.b64encode(bytes.fromhex(digest)).decode()
    result = aws("s3api", "put-object", "--bucket", cfg.bucket, "--key", cfg.key(name), "--body", str(path),
                 "--checksum-sha256", checksum, "--if-none-match", "*")
    if result.returncode == 0:
        return "uploaded"
    if "PreconditionFailed" not in result.stderr:
        raise Failure(f"could not upload {s3_url(cfg, name)}: {result.stderr.strip()}")
    if s3_checksum(cfg, name) != checksum:
        raise Failure(f"{s3_url(cfg, name)} already exists with other (or unverifiable) content. Snapshots are "
                      "never overwritten: choose a new CYBERAWARE_SNAPSHOT_ID.")
    return "already there"


# ---------------------------------------------------------------- checks

def preflight(mode, aws_needed=True, database_needed=True):
    """Check what the command needs and report every problem at once. Returns the snapshot
    settings and whether PGDATABASE has to be created."""
    problems, cfg, create = [], None, False
    missing = [name for name in PACKAGES if importlib.util.find_spec(name) is None]
    if missing:
        problems.append(f"Python packages missing: {', '.join(missing)}. Run: uv sync")
    if mode == "refresh" and not shutil.which("claude"):
        problems.append("the Claude Code command line (claude) is not on PATH; refresh mode uses it for new LLM answers")
    try:
        cfg = SnapshotConfig.from_env()
    except ValueError as error:
        problems.append(f"{error}. Set it in .env (see .env.example) and load .env")
    if aws_needed:
        if not shutil.which("aws"):
            problems.append("the AWS command line tool (aws) is not on PATH")
        else:
            result = aws("sts", "get-caller-identity")  # its output names the account: never printed
            if result.returncode:
                message = (result.stderr.strip().splitlines() or ["no message"])[-1]
                problems.append(f"AWS access failed ({message}). Sign in, for example with: aws login")
    if database_needed:
        try:
            create = check_database()
        except Failure as error:
            problems.append(str(error))
    if problems:
        raise Failure("cannot continue; nothing was changed:\n  - " + "\n  - ".join(problems))
    return cfg, create


def check_database():
    """False when PGDATABASE exists and accepts this user, True when it is absent and the user may
    create it. Raises Failure otherwise."""
    import psycopg

    name = os.environ.get("PGDATABASE", "").strip()
    if not name:
        raise Failure("PGDATABASE is not set. Copy .env.example to .env, fill it in and load it: "
                      "set -a; source .env; set +a")
    try:
        with psycopg.connect(dbname=MAINTENANCE_DB, connect_timeout=15) as connection:
            if not connection.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone():
                if not connection.execute("SELECT rolcreatedb OR rolsuper FROM pg_roles "
                                          "WHERE rolname = current_user").fetchone()[0]:
                    raise Failure(f"PostgreSQL database {name} does not exist, and user {connection.info.user} may "
                                  "not create databases. Ask the server's administrator to create it, or set "
                                  "PGDATABASE to an existing database.")
                return True
    except psycopg.OperationalError:
        pass  # the maintenance database may be closed to this user: try the target database itself
    try:
        with psycopg.connect(connect_timeout=15) as connection:
            connection.execute("SELECT 1")
    except psycopg.OperationalError as error:
        raise Failure(f"cannot connect to PostgreSQL database {name}: {str(error).strip()}") from None
    return False


def create_database(name):
    """Create the database if it is absent; never drops or changes an existing one."""
    import psycopg
    from psycopg import sql

    try:
        with psycopg.connect(dbname=MAINTENANCE_DB, autocommit=True, connect_timeout=15) as connection:
            if connection.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone():
                return False
            connection.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    except psycopg.Error as error:
        raise Failure(f"could not create PostgreSQL database {name}: {str(error).strip()}") from None
    say("created PostgreSQL database", name)
    return True


def check_inputs(manifest, raw, allow=()):
    """Stop unless raw/ holds exactly the manifest's files, each with its size and SHA-256."""
    files = {entry["path"]: entry for entry in manifest["files"]}
    present = [path for path in listing(raw) if path not in allow]
    known = [path for path in present if path in files]
    problems = [f"missing: {path}" for path in files if not (raw / path).is_file()]
    problems += [f"not in the manifest: {path}" for path in present if path not in files]
    problems += [f"differs from the manifest: {path}" for path, same in
                 zip(known, parallel(lambda path: matches(raw / path, files[path]), known)) if not same]
    if problems:
        more = f"\n  ... and {len(problems) - 10} more" if len(problems) > 10 else ""
        raise Failure(f"the inputs in {raw} do not match snapshot {manifest['snapshot_id']}:\n  "
                      + "\n  ".join(problems[:10]) + more + "\nRun setup again: it sets stale files aside and "
                      "restores the snapshot's files.")


def resolve_dates(recorded, coverage=None, subset=False):
    """Resolve the date settings once. Unset variables take the snapshot's recorded dates."""
    try:
        dates = DateConfig.from_env(defaults={key: recorded[key.lower()] for key in DEFAULTS})
    except ValueError as error:
        raise Failure(str(error)) from None
    if dates.as_dict() == recorded:
        return dates, "exact"
    if not subset:
        raise Failure(f"the date settings {dates.as_dict()} differ from the snapshot's recorded dates {recorded}. "
                      "For an exact reproduction, unset STUDY_START_DATE, STUDY_END_DATE and DATA_END_DATE"
                      + ("; to analyze part of the snapshot, add --subset." if coverage else "."))
    requested = dates.as_dict()
    if not coverage["first_day"] <= requested["study_start_date"] <= requested["data_end_date"] <= coverage["last_day"]:
        raise Failure(f"--subset dates must lie within the snapshot's coverage, {coverage['first_day']} to "
                      f"{coverage['last_day']}; got {requested}")
    return dates, "subset"


# ---------------------------------------------------------------- snapshots

def fetch_manifest(cfg, work):
    """Download the snapshot's manifest into work/. Returns the manifest and its SHA-256."""
    work.mkdir(parents=True, exist_ok=True)
    part = work / "manifest.json.part"
    if not s3_download(cfg, "manifest.json", part):
        raise Failure(f"{s3_url(cfg, 'manifest.json')} does not exist: snapshot {cfg.snapshot_id} was never "
                      "published, or its upload did not finish (the manifest is uploaded last). Check "
                      "CYBERAWARE_S3_BUCKET, CYBERAWARE_SNAPSHOT_PREFIX and CYBERAWARE_SNAPSHOT_ID.")
    digest = sha256(part)
    try:
        manifest = json.loads(part.read_text())
    except ValueError:
        raise Failure(f"{s3_url(cfg, 'manifest.json')} is not valid JSON") from None
    if manifest.get("snapshot_id") != cfg.snapshot_id:
        raise Failure(f"{s3_url(cfg, 'manifest.json')} describes snapshot {manifest.get('snapshot_id')!r}, "
                      f"not {cfg.snapshot_id!r}")
    unsafe = [entry.get("path") for entry in manifest.get("files", [])
              if not MANIFEST_PATH.fullmatch(str(entry.get("path")))]
    if unsafe or not manifest.get("files"):
        raise Failure(f"{s3_url(cfg, 'manifest.json')} lists no files, or unsafe file paths such as {unsafe[:1]}")
    local = work / "manifest.json"
    if local.exists() and sha256(local) != digest:
        part.unlink()
        raise Failure(f"the manifest of snapshot {cfg.snapshot_id} in S3 differs from {local}, restored earlier. "
                      "A published snapshot must not change: find out why before using it.")
    part.replace(local)
    return manifest, digest


def restore_files(cfg, work, manifest, reuse=None):
    """Make work/raw/ hold exactly the manifest's files, each checked by SHA-256. Files already
    there are kept if they match; other files are moved to work/set_aside/<time>/. A missing file
    is copied from `reuse` (a local folder) if its copy there matches, or else downloaded."""
    raw = work / "raw"
    files = {entry["path"]: entry for entry in manifest["files"]}
    aside = work / "set_aside" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    present = listing(raw)
    for path, keep in zip(present, parallel(lambda p: p in files and matches(raw / p, files[p]), present)):
        if keep:
            continue
        if path.endswith(".part"):  # an unfinished download
            (raw / path).unlink()
            continue
        (aside / path).parent.mkdir(parents=True, exist_ok=True)
        (raw / path).replace(aside / path)
        say(f"set aside {path} ({'not in the manifest' if path not in files else 'differs from the manifest'})"
            f" -> {aside / path}")
    done = itertools.count(1)

    def fetch(entry):
        dest = raw / entry["path"]
        if dest.exists():
            return "already here"
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_name(dest.name + ".part")
        local = reuse / entry["path"] if reuse else None
        if local and local.is_file() and matches(local, entry):
            shutil.copyfile(local, part)
            origin = f"copied from {reuse}"
        elif s3_download(cfg, "files/" + entry["path"], part):
            origin = "downloaded"
        else:
            raise Failure(f"snapshot {cfg.snapshot_id} lists {entry['path']}, but "
                          f"{s3_url(cfg, 'files/' + entry['path'])} does not exist")
        if not matches(part, entry):
            part.unlink()
            raise Failure(f"{entry['path']} {origin} does not match the size and SHA-256 in the manifest")
        part.replace(dest)
        if (number := next(done)) % 100 == 0:
            say(f"  {number} files restored")
        return "copied" if origin.startswith("copied") else origin

    counts = Counter(parallel(fetch, manifest["files"]))
    copied = f", {counts['copied']} copied from {reuse} after verification" if reuse else ""
    say(f"inputs: {counts['already here']} already here and verified{copied}, "
        f"{counts['downloaded']} downloaded from S3 and verified")


def local_snapshot(snapshot_id):
    """The working folder and manifest of a snapshot restored or published on this laptop."""
    if not SNAPSHOT_ID.fullmatch(snapshot_id):
        raise Failure(f"{snapshot_id!r} is not a snapshot ID")
    folder = SNAPSHOTS / snapshot_id
    state = read_json(folder / "setup.json") or {}
    if not state.get("completed_at") or not (state["mode"] == "reproduce" or state.get("published")):
        raise Failure(f"snapshot {snapshot_id} is not restored or published in {folder}. Restore it first: "
                      f"CYBERAWARE_SNAPSHOT_ID={snapshot_id} uv run python pipeline/manage.py setup --mode reproduce")
    return folder, read_json(folder / "manifest.json")


def code_identifiers():
    """What built the snapshot: commit, local changes, pipeline files, lock file, Python and packages."""
    def git(*args):
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()

    files = sorted(p for p in PIPELINE.iterdir() if p.suffix in (".py", ".sql"))
    return {
        "git_commit": git("rev-parse", "HEAD") or None,
        "git_uncommitted_changes": bool(git("status", "--porcelain", "--", "pipeline", "pyproject.toml", "uv.lock")),
        "pipeline_sha256": hashlib.sha256("".join(f"{p.name} {sha256(p)}\n" for p in files).encode()).hexdigest(),
        "uv_lock_sha256": sha256(ROOT / "uv.lock") if (ROOT / "uv.lock").exists() else None,
        "python": platform.python_version(),
        "packages": {name: importlib.metadata.version(name) for name in PACKAGES},
    }


def llm_summary(path, seeded_from):
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return {"path": LLM_CACHE, "answers": len(rows), "models": sorted({row["model"] for row in rows}),
            "seeded_from": seeded_from}


def publish(cfg, manifest_path, raw):
    """Upload every file of the manifest, then the manifest itself, last. Returns its SHA-256."""
    manifest, digest = read_json(manifest_path), sha256(manifest_path)
    existing = s3_checksum(cfg, "manifest.json")
    if existing is not None and existing != base64.b64encode(bytes.fromhex(digest)).decode():
        raise Failure(f"snapshot {cfg.snapshot_id} already exists at {s3_url(cfg, 'manifest.json')} with a different "
                      "manifest. Snapshots are never overwritten: choose a new CYBERAWARE_SNAPSHOT_ID.")
    check_inputs(manifest, raw)
    if existing is None:
        say(f"uploading {len(manifest['files'])} files to {s3_url(cfg, 'files/')}")
        counts = Counter(parallel(lambda entry: s3_put_once(cfg, "files/" + entry["path"], raw / entry["path"],
                                                            entry["sha256"]), manifest["files"]))
        say(f"{counts['uploaded']} uploaded, {counts['already there']} already there with the same SHA-256")
        s3_put_once(cfg, "manifest.json", manifest_path, digest)  # last: without it the snapshot is incomplete
    say(f"snapshot {cfg.snapshot_id} is published at {s3_url(cfg, 'manifest.json')}, manifest SHA-256 {digest}")
    return digest


# ---------------------------------------------------------------- the pipeline steps

def child_env(work, report, dates, metadata, llm_calls):
    """Each step gets the dates as literal values, so it never resolves them again."""
    env = {key: value for key, value in os.environ.items() if key != "CYBERAWARE_REUSE_EPSS_FROM"}
    env.update({key: dates.as_dict()[key.lower()] for key in DEFAULTS})
    env.update({"CYBERAWARE_DATA_DIR": str(work), "CYBERAWARE_REPORT_DIR": str(report),
                "CYBERAWARE_RUN_METADATA": json.dumps(metadata, sort_keys=True),
                "CYBERAWARE_LLM_CALLS": "1" if llm_calls else "0", "PYTHONUNBUFFERED": "1"})
    return env


def run_stages(env, stages=STAGES):
    for number, stage in enumerate(stages, 1):
        say(f"[{number}/{len(stages)}] {stage}")
        started = time.monotonic()
        result = subprocess.run([sys.executable, str(PIPELINE / f"{stage}.py")], cwd=ROOT, env=env)
        if result.returncode:
            raise Failure(f"step {stage} failed (exit code {result.returncode}); the steps after it did not run. "
                          "Fix the problem and run the command again: every step rebuilds its output from the start.")
        say(f"{stage} done in {time.monotonic() - started:.0f} s")


def record_published(cfg, work, report, state, digest):
    """A refresh is built before its manifest exists: add the manifest's SHA-256 to that build's
    run_config tables, if the database still holds it, and export the results again."""
    import psycopg

    try:
        with psycopg.connect() as connection:
            updated = sum(connection.execute(
                f"UPDATE {table} SET manifest_sha256 = %s WHERE snapshot_id = %s AND run_configuration = 'refresh' "
                "AND manifest_sha256 IS NULL", (digest, cfg.snapshot_id)).rowcount
                for table in ("clean.run_config", "serve.run_config"))
    except psycopg.Error as error:
        say(f"could not record the manifest SHA-256 in the database ({str(error).strip()}); "
            "run --mode reproduce to rebuild with it")
        return
    if updated:
        metadata = {"snapshot_id": cfg.snapshot_id, "manifest_sha256": digest, "run_configuration": "refresh"}
        run_stages(child_env(work, report, DateConfig.from_env({}, {k: state["dates"][k.lower()] for k in DEFAULTS}),
                             metadata, llm_calls=False), ["analyze"])


# ---------------------------------------------------------------- commands

def setup(args):
    cfg, create = preflight(args.mode)
    work = SNAPSHOTS / cfg.snapshot_id
    state = read_json(work / "setup.json")
    if args.mode == "reproduce":
        if state and state["mode"] == "refresh" and not state.get("published"):
            raise Failure(f"{work} holds refresh snapshot {cfg.snapshot_id}, not published yet. Finish it "
                          "(run --mode refresh, or publish) or choose another CYBERAWARE_SNAPSHOT_ID.")
        manifest, digest = fetch_manifest(cfg, work)
        dates, configuration = resolve_dates(manifest["dates"], manifest["coverage"], args.subset)
        say(f"snapshot {cfg.snapshot_id}: dates {dates.as_dict()} ({configuration}), manifest SHA-256 {digest}")
        if create:
            create_database(os.environ["PGDATABASE"])
        write_json(work / "setup.json", {"mode": "reproduce", "snapshot_id": cfg.snapshot_id,
                                         "manifest_sha256": digest, "completed_at": None})
        restore_files(cfg, work, manifest, Path(args.reuse_local).resolve() if args.reuse_local else None)
        check_inputs(manifest, work / "raw")
        write_json(work / "setup.json", {"mode": "reproduce", "snapshot_id": cfg.snapshot_id,
                                         "manifest_sha256": digest, "completed_at": now()})
    else:
        try:
            dates = DateConfig.from_env()
        except ValueError as error:
            raise Failure(str(error)) from None
        if dates.data_end_date > date.today():
            raise Failure(f"DATA_END_DATE {dates.data_end_date} is after today: the sources cannot hold later data")
        if state:
            if state["mode"] != "refresh" or state.get("published"):
                raise Failure(f"{work} already holds snapshot {cfg.snapshot_id}; a refresh needs a new "
                              "CYBERAWARE_SNAPSHOT_ID")
            if state["dates"] != dates.as_dict():
                raise Failure(f"{work} was started with dates {state['dates']}: use the same dates, or a new "
                              "CYBERAWARE_SNAPSHOT_ID")
        elif listing(work):
            raise Failure(f"{work} is not empty and has no setup record: move it away or choose a new "
                          "CYBERAWARE_SNAPSHOT_ID")
        if s3_checksum(cfg, "manifest.json") is not None:
            raise Failure(f"snapshot {cfg.snapshot_id} already exists at {s3_url(cfg, 'manifest.json')}; a refresh "
                          "needs a new CYBERAWARE_SNAPSHOT_ID")
        epss_source = local_snapshot(args.reuse_epss_from)[0] if args.reuse_epss_from else None
        llm_source = local_snapshot(args.reuse_llm_from) if args.reuse_llm_from else None
        if create:
            create_database(os.environ["PGDATABASE"])
        state = {"mode": "refresh", "snapshot_id": cfg.snapshot_id, "dates": dates.as_dict(),
                 "epss_reused_from": args.reuse_epss_from, "llm_seeded_from": args.reuse_llm_from,
                 "completed_at": None, "published": False}
        write_json(work / "setup.json", state)
        (work / "manifest.json").unlink(missing_ok=True)  # an unpublished manifest of an earlier attempt
        cache = work / "raw" / LLM_CACHE
        if cache.exists():  # from an earlier attempt: start again from the seed (or from nothing)
            aside = work / "set_aside" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") / LLM_CACHE
            aside.parent.mkdir(parents=True, exist_ok=True)
            cache.replace(aside)
            say("set aside the LLM answers of an earlier attempt ->", aside)
        env = child_env(work, REPORT, dates, {}, llm_calls=False)
        if epss_source:
            env["CYBERAWARE_REUSE_EPSS_FROM"] = str(epss_source)
        run_stages(env, ["download"])
        if llm_source:
            folder, old = llm_source
            entry = next((e for e in old["files"] if e["path"] == LLM_CACHE), None)
            if entry is None or not matches(folder / "raw" / LLM_CACHE, entry):
                raise Failure(f"{folder / 'raw' / LLM_CACHE} does not match snapshot {args.reuse_llm_from}'s manifest")
            cache.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(folder / "raw" / LLM_CACHE, cache)
            say(f"LLM answers seeded from snapshot {args.reuse_llm_from}")
        retrieval = read_json(work / "retrieval.json")
        write_json(work / "manifest.draft.json", {
            "format": 1, "snapshot_id": cfg.snapshot_id, "kind": "refresh", "dates": dates.as_dict(),
            "coverage": {"first_day": dates.as_dict()["study_start_date"], "last_day": dates.as_dict()["data_end_date"],
                         "epss_days_unavailable": retrieval["epss_days_unavailable"]},
            "retrieval": {"started_at": retrieval["started_at"], "finished_at": retrieval["finished_at"],
                          "epss_reused_from": args.reuse_epss_from, "note": REFRESH_NOTE},
            "files": sorted(retrieval["files"], key=lambda entry: entry["path"]),
        })
        write_json(work / "setup.json", {**state, "completed_at": now()})
    say(f"setup complete: {work}. Next: uv run python pipeline/manage.py run --mode {args.mode}")


def run(args):
    cfg, create = preflight(args.mode, aws_needed=args.mode == "refresh")
    if create:
        raise Failure(f"PostgreSQL database {os.environ['PGDATABASE']} does not exist: run setup first")
    work = SNAPSHOTS / cfg.snapshot_id
    state = read_json(work / "setup.json") or {}
    if state.get("mode") != args.mode or not state.get("completed_at"):
        raise Failure(f"setup --mode {args.mode} has not completed for snapshot {cfg.snapshot_id} ({work}). Run: "
                      f"uv run python pipeline/manage.py setup --mode {args.mode}")
    if args.mode == "reproduce":
        digest = sha256(work / "manifest.json")
        if digest != state["manifest_sha256"]:
            raise Failure(f"{work / 'manifest.json'} changed after setup; run setup again")
        manifest = read_json(work / "manifest.json")
        dates, configuration = resolve_dates(manifest["dates"], manifest["coverage"], args.subset)
        check_inputs(manifest, work / "raw")
        metadata = {"snapshot_id": cfg.snapshot_id, "manifest_sha256": digest, "run_configuration": configuration}
        say(f"snapshot {cfg.snapshot_id}: inputs verified; dates {dates.as_dict()} ({configuration})")
        run_stages(child_env(work, REPORT, dates, metadata, llm_calls=False))
    else:
        if state.get("published"):
            raise Failure(f"snapshot {cfg.snapshot_id} is already published; build it with --mode reproduce")
        dates, _ = resolve_dates(state["dates"])
        draft = read_json(work / "manifest.draft.json")
        check_inputs(draft, work / "raw", allow={LLM_CACHE})
        metadata = {"snapshot_id": cfg.snapshot_id, "manifest_sha256": None, "run_configuration": "refresh"}
        say(f"snapshot {cfg.snapshot_id} (refresh): inputs verified; dates {dates.as_dict()}")
        run_stages(child_env(work, REPORT, dates, metadata, llm_calls=True))
        cache = work / "raw" / LLM_CACHE
        entry = {"path": LLM_CACHE, "source": "llm", "size": cache.stat().st_size, "sha256": sha256(cache),
                 "seeded_from": state["llm_seeded_from"]}
        write_json(work / "manifest.json", {**draft, "files": draft["files"] + [entry],
                                            "llm_answers": llm_summary(cache, state["llm_seeded_from"]),
                                            "code": code_identifiers()})
        publish_command(args)
    say("done")


def publish_command(args):
    cfg, _ = preflight("publish")
    work = SNAPSHOTS / cfg.snapshot_id
    state = read_json(work / "setup.json") or {}
    if state.get("mode") != "refresh" or not (work / "manifest.json").exists():
        raise Failure(f"nothing to publish in {work}: publish follows a completed run --mode refresh")
    digest = publish(cfg, work / "manifest.json", work / "raw")
    write_json(work / "setup.json", {**state, "published": True, "manifest_sha256": digest})
    record_published(cfg, work, REPORT, state, digest)


def archive(args):
    cfg, _ = preflight("archive", database_needed=False)
    source = Path(args.source).resolve()
    work = SNAPSHOTS / cfg.snapshot_id
    manifest_path = work / "manifest.json"
    manifest = read_json(manifest_path)
    if manifest:
        if manifest.get("kind") != "archive":
            raise Failure(f"{work} already holds snapshot {cfg.snapshot_id}; choose a new CYBERAWARE_SNAPSHOT_ID")
        say(f"using the manifest written by an earlier attempt, {manifest_path}")
    elif listing(work):
        raise Failure(f"{work} is not empty: move it away or choose a new CYBERAWARE_SNAPSHOT_ID")
    else:
        if s3_checksum(cfg, "manifest.json") is not None:
            raise Failure(f"snapshot {cfg.snapshot_id} already exists in S3; choose a new CYBERAWARE_SNAPSHOT_ID")
        try:
            dates = DateConfig.from_env()
        except ValueError as error:
            raise Failure(str(error)) from None
        write_json(manifest_path, archive_manifest(cfg.snapshot_id, source, dates))
        say(f"wrote {manifest_path}")
    publish(cfg, manifest_path, source)
    say(f"next, to build from it: uv run python pipeline/manage.py setup --mode reproduce --reuse-local {args.source}")


def archive_manifest(snapshot_id, source, dates):
    """A manifest for files already on disk. It records only what can be known now."""
    paths = listing(source)
    names = [Path(path).name for path in paths]
    years = range(2002, dates.data_end_date.year + 1)
    problems = [f"{path} is an unfinished download" for path in paths if path.endswith(".part")]
    if names.count("known_exploited_vulnerabilities.csv") != 1:
        problems.append("expected exactly one known_exploited_vulnerabilities.csv")
    problems += [f"no NVD file nvdcve-2.0-{year}.json.gz" for year in years if f"nvdcve-2.0-{year}.json.gz" not in names]
    if LLM_CACHE not in paths:
        problems.append(f"no LLM answers at {LLM_CACHE}")
    if problems:
        raise Failure(f"{source} cannot be archived as one snapshot:\n  - " + "\n  - ".join(problems))
    days = {name[12:22] for name in names if name.startswith("epss_scores-")}
    first, last = dates.study_start_date, dates.data_end_date
    files = [{"path": path, "source": path.split("/")[0], "size": (source / path).stat().st_size,
              "sha256": digest, "retrieved_at": None,
              "local_modified_at": datetime.fromtimestamp((source / path).stat().st_mtime, timezone.utc)
              .isoformat(timespec="seconds")}
             for path, digest in zip(paths, parallel(lambda p: sha256(source / p), paths))]
    return {
        "format": 1, "snapshot_id": snapshot_id, "kind": "archive", "dates": dates.as_dict(),
        "coverage": {"first_day": first.isoformat(), "last_day": last.isoformat(),
                     "epss_days_unavailable": [str(first + timedelta(days=n)) for n in range((last - first).days + 1)
                                               if str(first + timedelta(days=n)) not in days]},
        "retrieval": {"started_at": None, "finished_at": None, "note": ARCHIVE_NOTE},
        "files": files, "llm_answers": llm_summary(source / LLM_CACHE, None), "code": code_identifiers(),
    }


def verify(args):
    cfg, _ = preflight("reproduce", database_needed=False)
    base = Path(args.work_dir).resolve()
    if base.exists() and any(base.iterdir()):
        raise Failure(f"{base} must be a new or empty folder")
    token, created, digests = secrets.token_hex(3), [], []
    try:
        for name in ("a", "b"):
            work, report = base / name / "data", base / name / "report"
            say(f"build {name}: restoring snapshot {cfg.snapshot_id} into {work}")
            manifest, digest = fetch_manifest(cfg, work)
            dates, _ = resolve_dates(manifest["dates"])
            restore_files(cfg, work, manifest)
            database = f"cyberaware_verify_{token}_{name}"
            if not create_database(database):
                raise Failure(f"database {database} already exists")
            created.append(database)
            env = child_env(work, report, dates, {"snapshot_id": cfg.snapshot_id, "manifest_sha256": digest,
                                                  "run_configuration": "exact"}, llm_calls=False)
            run_stages({**env, "PGDATABASE": database})
            digests.append(digest)
    finally:
        if not args.keep_databases:
            for database in created:
                drop_database(database)
    if digests[0] != digests[1]:
        raise Failure(f"the two restores read different manifests ({digests[0]}, {digests[1]})")
    differences = compare(base / "a/report/results", base / "b/report/results")
    if differences:
        raise Failure("the two builds differ:\n  " + "\n  ".join(differences))
    say(f"the two builds of snapshot {cfg.snapshot_id} gave identical result CSV files "
        f"({len(list((base / 'a/report/results').glob('*.csv')))} files compared; charts are not compared)")


def drop_database(name):
    """Drop a database that verify created in this run, and only such a database."""
    import psycopg
    from psycopg import sql

    if not name.startswith("cyberaware_verify_"):
        raise Failure(f"refusing to drop {name}")
    with psycopg.connect(dbname=MAINTENANCE_DB, autocommit=True, connect_timeout=15) as connection:
        connection.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(name)))
    say("dropped the disposable database", name)


def compare(folder_a, folder_b):
    """Differences between two folders of result CSV files, each read with its rows sorted."""
    def rows(path):
        with open(path, newline="", encoding="utf-8") as f:
            lines = [tuple(row) for row in csv.reader(f)]
        return lines[:1] + sorted(lines[1:])

    names_a = {p.name for p in Path(folder_a).glob("*.csv")}
    names_b = {p.name for p in Path(folder_b).glob("*.csv")}
    differences = [f"{name}: only in {folder_a if name in names_a else folder_b}" for name in sorted(names_a ^ names_b)]
    for name in sorted(names_a & names_b):
        a, b = rows(Path(folder_a) / name), rows(Path(folder_b) / name)
        if a != b:
            only_a, only_b = Counter(a) - Counter(b), Counter(b) - Counter(a)
            differences.append(f"{name}: {sum(only_a.values())} rows only in A, {sum(only_b.values())} only in B; "
                               f"first in A {next(iter(only_a), None)}, first in B {next(iter(only_b), None)}")
    return differences


def compare_command(args):
    differences = compare(args.folder_a, args.folder_b)
    for line in differences:
        print(line)
    if differences:
        raise Failure(f"{len(differences)} result files differ")
    say(f"identical: {len(list(Path(args.folder_a).glob('*.csv')))} CSV files, compared with their rows sorted")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("setup", help="check prerequisites and retrieve the inputs")
    command.add_argument("--mode", choices=["reproduce", "refresh"], required=True)
    command.add_argument("--subset", action="store_true", help="reproduce: allow dates inside the snapshot's coverage")
    command.add_argument("--reuse-local", metavar="DIR", help="reproduce: copy files from DIR when their SHA-256 matches")
    command.add_argument("--reuse-epss-from", metavar="ID", help="refresh: reuse matching EPSS daily files of snapshot ID")
    command.add_argument("--reuse-llm-from", metavar="ID", help="refresh: start from the LLM answers of snapshot ID")
    command.set_defaults(function=setup)
    command = commands.add_parser("run", help="prepare -> load -> transform -> analyze")
    command.add_argument("--mode", choices=["reproduce", "refresh"], required=True)
    command.add_argument("--subset", action="store_true", help="reproduce: allow dates inside the snapshot's coverage")
    command.set_defaults(function=run)
    commands.add_parser("publish", help="retry publishing a completed refresh").set_defaults(function=publish_command)
    command = commands.add_parser("archive", help="publish existing local files as a new snapshot")
    command.add_argument("--from", dest="source", required=True, metavar="DIR")
    command.set_defaults(function=archive)
    command = commands.add_parser("verify", help="two clean builds of the snapshot in disposable databases")
    command.add_argument("--work-dir", required=True, metavar="DIR")
    command.add_argument("--keep-databases", action="store_true")
    command.set_defaults(function=verify)
    command = commands.add_parser("compare", help="compare two folders of result CSV files")
    command.add_argument("folder_a")
    command.add_argument("folder_b")
    command.set_defaults(function=compare_command)
    args = parser.parse_args(argv)
    if args.command == "setup" and args.mode == "reproduce" and (args.reuse_epss_from or args.reuse_llm_from):
        parser.error("--reuse-epss-from and --reuse-llm-from apply to --mode refresh")
    if args.command == "setup" and args.mode == "refresh" and (args.subset or args.reuse_local):
        parser.error("--subset and --reuse-local apply to --mode reproduce")
    if args.command == "run" and args.mode == "refresh" and args.subset:
        parser.error("--subset applies to --mode reproduce")
    try:
        args.function(args)
    except Failure as error:
        print(f"manage: error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
