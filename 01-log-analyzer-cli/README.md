# Module 1: Linux Log Ingestion & Query CLI

A command-line log ingestion and analytics utility built in Python and SQLite. Designed to parse raw web server access logs, anonymize client IP addresses via SHA-256, prevent duplicate entries, and query high-frequency HTTP error endpoints.

## Key Engineering Highlights
- **Idempotent Ingestion:** Computes a SHA-256 hash per log line ('line_hash UNIQUE') so re-running ingestion on rotated logs never create duplicate database rows.
- **Privacy & Security:** Masks raw client IP addresses with salted SHA-256 hashing before storage and uses strictly parameterized SQL quries ('?' placeholders) to prevent SQL injection.
- **Query Performance:** Uses a composite index ('idx_status_endpoint') on '(status_code, endpoint)' for fast affregation of 4xx/5xx error spikes.

## Quickstart (Linux / macOS / WSL)

```bash
# 1. Ingest sample access logs into SQLite and view top errors
python3 analyzer.py --ingest sample_access.log --errors

# 2. Filter strictly for server-side 500+ errors
python3 analyzer.py --errors --min-status 500

# 3. Run the automated test suite
pip install -r requirements.txt
pytest -v