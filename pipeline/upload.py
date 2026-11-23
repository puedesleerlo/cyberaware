"""Step 2: copy the downloaded files to the team's S3 bucket, so the raw data is stored in S3.

Run from the project root: uv run python pipeline/upload.py <bucket-name>

Every file under data/raw/ goes to s3://<bucket-name>/raw/ unchanged, in the same folders.
Only new or changed files are sent, so this can be run again. Nothing is deleted from the bucket.
Needs the AWS command line tool, signed in.
"""
import subprocess
import sys

if len(sys.argv) != 2:
    sys.exit("Usage: uv run python pipeline/upload.py <bucket-name>")

subprocess.run(["aws", "s3", "sync", "data/raw", f"s3://{sys.argv[1]}/raw", "--exclude", "*.DS_Store"], check=True)
