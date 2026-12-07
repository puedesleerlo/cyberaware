"""A stand-in for the AWS command line in tests: the commands manage.py uses, on a local folder.

FAKE_S3_DIR is the folder: <dir>/<bucket>/<key> holds objects, <dir>/.checksums/<bucket>/<key>
the SHA-256 (base64) of objects uploaded with one, and <dir>/calls.log one line per call.
FAKE_AWS_SIGNED_OUT=1 makes every call fail as with an expired session.
"""
import base64
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

store = Path(os.environ["FAKE_S3_DIR"])
args = sys.argv[1:]
with open(store / "calls.log", "a") as log:
    log.write(" ".join(args) + "\n")


def option(name):
    return args[args.index(name) + 1] if name in args else None


def fail(message, code=254):
    print(message, file=sys.stderr)
    sys.exit(code)


if os.environ.get("FAKE_AWS_SIGNED_OUT"):
    fail("Your session has expired. Please reauthenticate using 'aws login'.")
if args[:2] == ["sts", "get-caller-identity"]:
    print(json.dumps({"Account": "000000000000"}))
elif args[:2] == ["s3", "cp"]:
    bucket, key = args[2].removeprefix("s3://").split("/", 1)
    source = store / bucket / key
    if not source.is_file():
        fail(f'fatal error: An error occurred (404) when calling the HeadObject operation: Key "{key}" does not exist', 1)
    shutil.copyfile(source, args[3])
elif args[:2] == ["s3api", "head-object"]:
    target = store / option("--bucket") / option("--key")
    if not target.is_file():
        fail("An error occurred (404) when calling the HeadObject operation: Not Found")
    answer = {"ContentLength": target.stat().st_size}
    checksum = store / ".checksums" / option("--bucket") / option("--key")
    if checksum.is_file() and option("--checksum-mode") == "ENABLED":
        answer["ChecksumSHA256"] = checksum.read_text()
    print(json.dumps(answer))
elif args[:2] == ["s3api", "put-object"]:
    target = store / option("--bucket") / option("--key")
    body = Path(option("--body")).read_bytes()
    actual = base64.b64encode(hashlib.sha256(body).digest()).decode()
    if option("--checksum-sha256") not in (None, actual):
        fail("An error occurred (BadDigest) when calling the PutObject operation: The SHA256 you specified did not match")
    if option("--if-none-match") == "*" and target.exists():
        fail("An error occurred (PreconditionFailed) when calling the PutObject operation: "
             "At least one of the pre-conditions you specified did not hold")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)
    checksum = store / ".checksums" / option("--bucket") / option("--key")
    checksum.parent.mkdir(parents=True, exist_ok=True)
    checksum.write_text(actual)
    print(json.dumps({"ETag": '"fake"', "ChecksumSHA256": actual}))
else:
    fail(f"fake aws: unsupported command {args}", 2)
