"""FastAPI REST API for querying governance transaction history."""

import json
import sqlite3
from typing import Optional
from urllib.request import urlopen

from fastapi import FastAPI, Query, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pathlib import Path as _Path

import db

app = FastAPI(title="PostFiat Governance History", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_conn: Optional[sqlite3.Connection] = None
VHS_URL = "https://vhs.testnet.postfiat.org/v1/network/validators/testnet"


def get_conn() -> sqlite3.Connection:
    assert _conn is not None, "Database connection not initialized"
    return _conn


def set_conn(conn: sqlite3.Connection) -> None:
    global _conn
    _conn = conn


def _parse_json_fields(row: dict) -> dict:
    for field in ("raw_payload", "scores_json"):
        if row.get(field):
            try:
                row[field] = json.loads(row[field])
            except (json.JSONDecodeError, TypeError):
                pass
    return row


@app.get("/governance/stats")
def governance_stats() -> dict:
    """Summary counts by action_type."""
    return {"stats": db.get_stats(get_conn())}


@app.get("/governance/{tx_hash}")
def get_governance_tx(tx_hash: str) -> dict:
    """Single transaction detail by tx_hash."""
    row = db.get_transaction(get_conn(), tx_hash)
    if row is None:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return _parse_json_fields(row)


@app.get("/governance")
def list_governance(
    validator: Optional[str] = Query(None),
    action_type: Optional[str] = Query(None),
    from_ts: Optional[str] = Query(None, description="ISO 8601 lower bound"),
    to_ts: Optional[str] = Query(None, description="ISO 8601 upper bound"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
) -> dict:
    """Paginated, filtered list of governance transactions."""
    rows, total = db.query_governance(
        get_conn(),
        validator=validator,
        action_type=action_type,
        from_ts=from_ts,
        to_ts=to_ts,
        page=page,
        page_size=page_size,
    )
    return {
        "data": [_parse_json_fields(r) for r in rows],
        "page": page,
        "page_size": page_size,
        "total": total,
    }


@app.get("/validators")
def list_validators() -> dict:
    """Proxy VHS validator list with all 40 testnet validators."""
    try:
        with urlopen(VHS_URL, timeout=10) as resp:
            data = json.loads(resp.read())
        return data
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"VHS fetch failed: {e}")


@app.get("/dashboard")
async def dashboard():
    return FileResponse(_Path(__file__).parent / "governance-dashboard.html")
