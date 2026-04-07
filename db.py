"""SQLite schema, connection management, and query helpers for governance transactions."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS governance_transactions (
    tx_hash           TEXT PRIMARY KEY,
    validator_address TEXT NOT NULL,
    action_type       TEXT NOT NULL,
    memo_schema       TEXT NOT NULL,
    raw_payload       TEXT NOT NULL,
    scores_json       TEXT,
    timestamp         TEXT NOT NULL,
    ledger_index      INTEGER NOT NULL,
    created_at        TEXT NOT NULL
);
"""

_CREATE_INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_gov_validator ON governance_transactions(validator_address);",
    "CREATE INDEX IF NOT EXISTS idx_gov_action    ON governance_transactions(action_type);",
    "CREATE INDEX IF NOT EXISTS idx_gov_timestamp ON governance_transactions(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_gov_ledger    ON governance_transactions(ledger_index);",
]

_INSERT = """
INSERT OR IGNORE INTO governance_transactions
    (tx_hash, validator_address, action_type, memo_schema, raw_payload,
     scores_json, timestamp, ledger_index, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
"""


def get_connection(db_path: str) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.row_factory = sqlite3.Row
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.execute(_CREATE_TABLE)
    for idx_sql in _CREATE_INDEXES:
        conn.execute(idx_sql)
    conn.commit()


def insert_transactions_batch(conn: sqlite3.Connection, records: list[dict[str, Any]]) -> int:
    now = datetime.now(timezone.utc).isoformat()
    inserted = 0
    with conn:
        for r in records:
            cursor = conn.execute(
                _INSERT,
                (
                    r["tx_hash"],
                    r["validator_address"],
                    r["action_type"],
                    r["memo_schema"],
                    r["raw_payload"],
                    r.get("scores_json"),
                    r["timestamp"],
                    r["ledger_index"],
                    now,
                ),
            )
            inserted += cursor.rowcount
    return inserted


def query_governance(
    conn: sqlite3.Connection,
    *,
    validator: Optional[str] = None,
    action_type: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[dict[str, Any]], int]:
    where_clauses: list[str] = []
    params: list[Any] = []

    if validator:
        where_clauses.append("validator_address = ?")
        params.append(validator)
    if action_type:
        where_clauses.append("action_type = ?")
        params.append(action_type)
    if from_ts:
        where_clauses.append("timestamp >= ?")
        params.append(from_ts)
    if to_ts:
        where_clauses.append("timestamp <= ?")
        params.append(to_ts)

    where = (" WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    count_row = conn.execute(f"SELECT COUNT(*) FROM governance_transactions{where}", params).fetchone()
    total = count_row[0]

    offset = (page - 1) * page_size
    rows = conn.execute(
        f"SELECT * FROM governance_transactions{where} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        params + [page_size, offset],
    ).fetchall()

    return [dict(r) for r in rows], total


def get_transaction(conn: sqlite3.Connection, tx_hash: str) -> Optional[dict[str, Any]]:
    row = conn.execute(
        "SELECT * FROM governance_transactions WHERE tx_hash = ?", (tx_hash,)
    ).fetchone()
    return dict(row) if row else None


def get_stats(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT action_type, COUNT(*) as count FROM governance_transactions GROUP BY action_type ORDER BY count DESC"
    ).fetchall()
    return [dict(r) for r in rows]
