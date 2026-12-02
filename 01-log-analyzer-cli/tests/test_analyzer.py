import sqlite3
from pathlib import Path
import pytest
from analyzer import anonymize_ip, get_top_errors, ingest_logs, init_db, parse_log_line


@pytest.fixture
def db_conn():
    conn = sqlite3.connect(":memory:")
    init_db(conn)
    yield conn
    conn.close()


def test_anonymize_ip_is_deterministic_and_masked():
    raw_ip = "192.168.1.50"
    hashed = anonymize_ip(raw_ip)
    assert raw_ip not in hashed
    assert len(hashed) == 16
    assert hashed == anonymize_ip(raw_ip)


def test_parse_valid_and_malformed_lines():
    valid = '10.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "GET /api/v1/feed HTTP/1.1" 200 512'
    parsed = parse_log_line(valid)
    assert parsed is not None
    assert parsed[3] == "GET"
    assert parsed[4] == "/api/v1/feed"
    assert parsed[5] == 200

    assert parse_log_line("CORRUPTED ENTRY") is None


def test_idempotent_ingestion_and_error_aggregation(db_conn, tmp_path: Path):
    log_file = tmp_path / "test.log"
    log_file.write_text(
        '10.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "POST /api/v1/boards HTTP/1.1" 500 128\n'
        '10.0.0.2 - - [01/Dec/2026:10:01:00 +0000] "POST /api/v1/boards HTTP/1.1" 500 128\n'
        '10.0.0.3 - - [01/Dec/2026:10:02:00 +0000] "GET /api/v1/pins HTTP/1.1" 200 512\n'
        'INVALID_LINE\n',
        encoding="utf-8",
    )

    inserted, skipped = ingest_logs(db_conn, log_file)
    assert inserted == 3
    assert skipped == 1

    # Re-ingesting the same file should skip all 3 duplicates
    inserted_2, skipped_2 = ingest_logs(db_conn, log_file)
    assert inserted_2 == 0
    assert skipped_2 == 4

    errors = get_top_errors(db_conn)
    assert errors == [("/api/v1/boards", 500, 2)]