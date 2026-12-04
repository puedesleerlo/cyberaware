"""Step 5: integrate the three sources and build the serving tables.

Run from the project root, after load.py: uv run python pipeline/transform.py

1. 6_integrate.sql lines up the sources: early EPSS dates, product names recovered by rules,
   KEV vendor spellings matched to NVD vendors.
2. A large language model (LLM) names the product of each flaw in the Q3 test sample, so it can
   be compared with the rules, and of each flaw that has no product list and no reporter names,
   the case where it beat the rules. The model is Claude Haiku, called through the Claude Code
   command line (`claude -p`), 40 records per call. Its answers are saved as a raw file,
   data/raw/llm/llm_answers.csv, which upload.py copies to S3 like the downloads. Records already
   in that file are not sent again: with the file in place, a re-run makes no LLM calls and
   gives the same result.
3. 7_serve.sql builds the serving tables that answer the four questions.
"""
import csv
import json
import subprocess
from pathlib import Path

import psycopg

answers_path = Path("data/raw/llm/llm_answers.csv")
answers_path.parent.mkdir(parents=True, exist_ok=True)

with psycopg.connect() as connection:
    connection.execute(Path("pipeline/6_integrate.sql").read_text())
    print("integrated the sources")
    requests = connection.execute(
        "SELECT cve_id, input, reporter_names, description FROM integrated.llm_requests ORDER BY input, cve_id"
    ).fetchall()

# 2. The LLM. Only the records not yet in the answers file are sent.
answered = set()
if answers_path.exists():
    with open(answers_path, newline="", encoding="utf-8") as f:
        answered = {(row["cve_id"], row["input"]) for row in csv.DictReader(f)}
todo = [request for request in requests if (request[0], request[1]) not in answered]
batches = [[r for r in todo if r[1] == kind][i:i + 40]
           for kind in ("reporter names", "description only")
           for i in range(0, sum(1 for r in todo if r[1] == kind), 40)]
print(f"LLM: {len(requests)} requests, {len(todo)} not answered yet, {len(batches)} calls")

instructions = (
    "Each item in the JSON array below is a software vulnerability record from the US National "
    "Vulnerability Database (NVD). For each record, name the affected software as NVD writes it in "
    "a CPE 2.3 identifier, cpe:2.3:a:VENDOR:PRODUCT:...: the vendor and product identifiers in lower "
    "case, words joined by underscores (for example microsoft and windows_10, apache and "
    "http_server, google and chrome). If a record names several products, give the main affected "
    "one. If you cannot tell, use null. Reply with only a JSON array of objects with the keys id, "
    "vendor and product, one per record."
)
new_file = not answers_path.exists()
with open(answers_path, "a", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    if new_file:
        writer.writerow(["cve_id", "input", "vendor", "product", "model"])
    for start in range(0, len(batches), 6):  # six calls at a time
        running = []
        for batch in batches[start:start + 6]:
            records = [{"id": cve_id, "reporter_names": names, "description": description}
                       if kind == "reporter names" else {"id": cve_id, "description": description}
                       for cve_id, kind, names, description in batch]
            process = subprocess.Popen(
                ["claude", "-p", "--model", "haiku", "--output-format", "json", "--tools", "",
                 "--no-session-persistence", "--system-prompt", "You answer with JSON only.",
                 instructions + "\n\n" + json.dumps(records)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
            running.append((batch, process))
        for batch, process in running:
            output = json.loads(process.communicate()[0] or "{}")
            text = output.get("result") or ""
            try:
                answers = {a["id"]: a for a in json.loads(text[text.find("["):text.rfind("]") + 1])}
            except (ValueError, KeyError, TypeError):
                print("  a call gave no readable answer; its records will be asked again on the next run")
                continue
            model = next(iter(output.get("modelUsage") or {"haiku": None}))
            for cve_id, kind, _, _ in batch:
                if cve_id in answers:
                    writer.writerow([cve_id, kind, answers[cve_id].get("vendor"), answers[cve_id].get("product"), model])
            f.flush()
        print(f"  {min(start + 6, len(batches))} of {len(batches)} calls done")

# 3. Load the answers and build the serving tables, in one transaction.
with psycopg.connect() as connection:
    connection.execute("DROP TABLE IF EXISTS integrated.llm_answers; "
                       "CREATE TABLE integrated.llm_answers (cve_id text, input text, vendor text, product text, model text)")
    with connection.cursor().copy("COPY integrated.llm_answers FROM STDIN (FORMAT csv, HEADER true)") as copy:
        copy.write(answers_path.read_bytes())
    connection.execute(Path("pipeline/7_serve.sql").read_text())
    print("built the serving tables\n")

    for table in ("serve.q1_capture", "serve.q2_disagreement", "serve.q3_accuracy", "serve.q4_top_vendors"):
        cursor = connection.execute(f"SELECT * FROM {table}")
        print(table)
        print("  " + " | ".join(column.name for column in cursor.description))
        for row in cursor.fetchall():
            print("  " + " | ".join(str(value) for value in row))
        print()
