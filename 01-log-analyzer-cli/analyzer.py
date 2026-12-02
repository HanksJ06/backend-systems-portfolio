import argparse
import hashlib
import re
import sqlite3
from pathlib import Path
from typing import Optional

# Matches standard Nginx / Apache combined log format
LOG_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+).*?\[(?P<timestamp>.*?)\]\s+"(?P<method>\w+)\s+(?P<endpoint>\S+).*?"\s+(?P<status>\d{3})'
)


def anonymize_ip(ip_address: str, salt: str = "pinterest-portfolio-salt") -> str:
    """Hashes raw IP addresses using SHA-256 for privacy-safe analytics."""
    payload = f"{salt}:{ip_address}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def compute_line_hash(raw_line: str) -> str:
    """Generates a deterministic SHA-256 hash to prevent duplicate log ingestion."""
    return hashlib.sha256(raw_line.strip().encode("utf-8")).hexdigest()


def init_db(conn: sqlite3.Connection) -> None:
    """Initializes the SQLite schema and composite indexes."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            line_hash TEXT UNIQUE NOT NULL,
            ip_hash TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            method TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            status_code INTEGER NOT NULL
        );
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_status_endpoint ON access_logs(status_code, endpoint);"
    )
    conn.commit()


def parse_log_line(line: str) -> Optional[tuple[str, str, str, str, str, int]]:
    """Parses a single log line into structured, parameterized database values."""
    match = LOG_PATTERN.search(line)
    if not match:
        return None
    return (
        compute_line_hash(line),
        anonymize_ip(match.group("ip")),
        match.group("timestamp"),
        match.group("method"),
        match.group("endpoint"),
        int(match.group("status")),
    )


def ingest_logs(conn: sqlite3.Connection, log_file: Path) -> tuple[int, int]:
    """Ingests a log file into SQLite, skipping malformed or duplicate lines."""
    if not log_file.exists():
        raise FileNotFoundError(f"Log file not found: {log_file}")

    parsed_records = []
    skipped = 0

    with log_file.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = parse_log_line(line)
            if record:
                parsed_records.append(record)
            else:
                skipped += 1

    before_count = conn.execute("SELECT COUNT(*) FROM access_logs;").fetchone()[0]
    conn.executemany(
        """
        INSERT OR IGNORE INTO access_logs (line_hash, ip_hash, timestamp, method, endpoint, status_code)
        VALUES (?, ?, ?, ?, ?, ?);
        """,
        parsed_records,
    )
    conn.commit()
    after_count = conn.execute("SELECT COUNT(*) FROM access_logs;").fetchone()[0]

    inserted = after_count - before_count
    duplicates = len(parsed_records) - inserted
    return inserted, skipped + duplicates


def get_top_errors(conn: sqlite3.Connection, min_status: int = 400, limit: int = 10) -> list[tuple[str, int, int]]:
    """Queries the most frequent HTTP 4xx/5xx error endpoints."""
    cursor = conn.execute(
        """
        SELECT endpoint, status_code, COUNT(*) AS hit_count
        FROM access_logs
        WHERE status_code >= ?
        GROUP BY endpoint, status_code
        ORDER BY hit_count DESC
        LIMIT ?;
        """,
        (min_status, limit),
    )
    return cursor.fetchall()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Linux Web Server Log Ingestion & SQLite Error Analyzer CLI"
    )
    parser.add_argument("--ingest", type=Path, help="Path to raw server access log file")
    parser.add_argument("--db", type=Path, default=Path("logs.db"), help="Path to SQLite database")
    parser.add_argument("--errors", action="store_true", help="Display top HTTP 4xx/5xx error endpoints")
    parser.add_argument("--min-status", type=int, default=400, help="Minimum HTTP status code filter (default: 400)")
    args = parser.parse_args()

    with sqlite3.connect(args.db) as conn:
        init_db(conn)
        if args.ingest:
            inserted, ignored = ingest_logs(conn, args.ingest)
            print(f"Ingestion complete: {inserted} new records added, {ignored} malformed/duplicate lines skipped.")
        if args.errors:
            errors = get_top_errors(conn, min_status=args.min_status)
            if not errors:
                print("No matching error records found.")
            else:
                print(f"\nTop Endpoints (HTTP >= {args.min_status}):")
                for endpoint, status, count in errors:
                    print(f"  [{status}] {endpoint:<25} -> {count} hits")


if __name__ == "__main__":
    main()