import argparse
import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from parsers import parse_ssh_line, parse_http_line

DB_PATH = "msoc.db"

# One reader for both sources: the source name selects the parser function.
PARSERS = {
    "ssh": parse_ssh_line,
    "http": parse_http_line,
}

INSERT_EVENT = """
    INSERT INTO events (import_id, timestamp, source, file, line_number,
                        ip, type, severity, status_code, summary, raw)
    VALUES (:import_id, :timestamp, :source, :file, :line_number,
            :ip, :type, :severity, :status_code, :summary, :raw)
"""

INSERT_IMPORT = """
    INSERT INTO imports (file, file_sha256, source, imported_at,
                         accepted, rejected, result)
    VALUES (?, ?, ?, ?, ?, ?, ?)
"""
def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
def read_log_file(path, parse_function):
    events = []
    rejected = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for number, text in enumerate(f, start=1):
            if not text.strip():
                continue                      # blank line: ignored, not an error
            event, error = parse_function(text)
            if event is None:
                rejected.append((number, error, text.strip()))
            else:
                event["line_number"] = number
                events.append(event)
    return events, rejected
def import_result(accepted, rejected):
    if accepted == 0:
        return "failed"
    if rejected > 0:
        return "partial"
    return "ok"
def import_file(path, source, db_path=DB_PATH):
    """Import one file. Returns a report dictionary."""
    if source not in PARSERS:
        raise ValueError(f"unknown source '{source}' (expected: {', '.join(PARSERS)})")
    if not Path(path).is_file():
        raise FileNotFoundError(f"file not found: {path}")

    file_name = Path(path).name
    file_hash = sha256_of_file(path)
    events, rejected = read_log_file(path, PARSERS[source])
    result = import_result(len(events), len(rejected))

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        previous = conn.execute(
            "SELECT id, imported_at FROM imports "
            "WHERE file_sha256 = ? AND result != 'failed'",
            (file_hash,),
        ).fetchone()
        if previous is not None:
            return {
                "status": "duplicate", "file": file_name, "source": source,
                "previous_import_id": previous[0], "previous_date": previous[1],
                "accepted": 0, "rejected": 0, "result": "skipped",
                "rejected_lines": [],
            }
        with conn:
            cursor = conn.execute(INSERT_IMPORT, (
                file_name, file_hash, source, utc_now(),
                len(events), len(rejected), result,
            ))
            import_id = cursor.lastrowid
            for event in events:
                event["import_id"] = import_id
                event["file"] = file_name
            conn.executemany(INSERT_EVENT, events)
    finally:
        conn.close()
    return {
        "status": "imported", "file": file_name, "source": source,
        "import_id": import_id, "accepted": len(events),
        "rejected": len(rejected), "result": result,
        "rejected_lines": rejected,
    }
def print_report(report):
    print(f"File   : {report['file']} ({report['source']})")
    if report["status"] == "duplicate":
        print(f"Result : SKIPPED, this file was already imported "
              f"(import #{report['previous_import_id']} on {report['previous_date']})")
        return
    print(f"Import : #{report['import_id']}")
    print(f"Result : {report['result']} - "
          f"{report['accepted']} accepted, {report['rejected']} rejected")
    for number, reason, text in report["rejected_lines"]:
        print(f"   line {number}: {reason} | {text}")
def main():
    parser = argparse.ArgumentParser(description="Import a log file into MiniSOC.")
    parser.add_argument("source", choices=list(PARSERS), help="log type")
    parser.add_argument("path", help="path to the log file")
    args = parser.parse_args()
    try:
        report = import_file(args.path, args.source)
    except (ValueError, FileNotFoundError) as e:
        print("Error:", e)
        return
    print_report(report)
if __name__ == "__main__":
    main()