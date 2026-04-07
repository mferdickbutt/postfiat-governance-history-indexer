"""Ledger scanner: polls XRPL accounts for governance memo transactions and indexes them."""

import json
import logging
import time
import zlib
from datetime import datetime, timezone
from typing import Any, Optional

from xrpl.clients import JsonRpcClient
from xrpl.models.requests import AccountTx

import db

logger = logging.getLogger(__name__)

# Maps hex-decoded MemoType to (action_type, schema)
GOVERNANCE_SCHEMAS: dict[str, str] = {
    "postfiat.unl_vote.v1": "unl_vote",
    "postfiat.validator_health_signature.v1": "health_signature",
    "postfiat.unl_amendment.v1": "amendment_proposal",
    "postfiat.unl_amendment_receipt.v1": "amendment_receipt",
}


def decode_hex_field(hex_value: str) -> str:
    try:
        return bytes.fromhex(hex_value.strip()).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""


def decode_memo_data(data_hex: str, format_hex: Optional[str]) -> Optional[str]:
    is_zlib = False
    if format_hex:
        fmt = decode_hex_field(format_hex)
        is_zlib = "zlib" in fmt.lower()

    raw_bytes = bytes.fromhex(data_hex)
    if is_zlib:
        try:
            decompressed = zlib.decompress(raw_bytes)
        except zlib.error:
            return None
        return decompressed.decode("utf-8")
    else:
        try:
            return raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return None


def classify_memo(memo: dict[str, Any]) -> Optional[tuple[str, str, dict[str, Any]]]:
    """Return (action_type, memo_schema, payload) or None if not a governance memo."""
    memo_type_hex = memo.get("MemoType") or memo.get("memo_type")
    if not memo_type_hex:
        return None

    memo_type = decode_hex_field(memo_type_hex)
    if memo_type not in GOVERNANCE_SCHEMAS:
        return None

    action_type = GOVERNANCE_SCHEMAS[memo_type]

    data_hex = memo.get("MemoData") or memo.get("memo_data")
    if not data_hex:
        return None

    format_hex = memo.get("MemoFormat") or memo.get("memo_format")
    text = decode_memo_data(data_hex, format_hex)
    if text is None:
        return None

    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None

    if not isinstance(payload, dict):
        return None

    return (action_type, memo_type, payload)


def extract_scores(action_type: str, payload: dict[str, Any]) -> Optional[str]:
    """Extract a score summary from the payload based on action type."""
    scores: Optional[dict[str, Any]] = None

    if action_type == "unl_vote":
        scores = {
            "verdict": payload.get("verdict"),
            "breaches": payload.get("breaches", []),
        }
    elif action_type == "health_signature":
        scores = {
            "peer_scores": payload.get("peer_scores", []),
            "actions": payload.get("actions", []),
        }
    elif action_type == "amendment_proposal":
        scores = {
            "amendment_action": payload.get("amendment_action"),
            "agreement_ratio": payload.get("agreement_ratio"),
            "score_summary": payload.get("score_summary"),
        }
    elif action_type == "amendment_receipt":
        scores = {
            "result": payload.get("result"),
            "endorsement_count": payload.get("endorsement_count"),
            "endorsement_ratio": payload.get("endorsement_ratio"),
        }

    return json.dumps(scores, separators=(",", ":")) if scores else None


def extract_timestamp(payload: dict[str, Any]) -> str:
    """Try common timestamp keys, fall back to now."""
    for key in ("evaluated_at", "proposed_at", "executed_at", "ts", "timestamp"):
        val = payload.get(key)
        if val and isinstance(val, str):
            return val
    return datetime.now(timezone.utc).isoformat()


def process_transaction(raw_entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract governance records from a raw AccountTx response entry."""
    # Resolve tx container (handles both xrpl-py v3 and v4 formats)
    if isinstance(raw_entry.get("tx"), dict):
        tx_container = raw_entry["tx"]
    elif isinstance(raw_entry.get("tx_json"), dict):
        tx_container = raw_entry["tx_json"]
    else:
        tx_container = raw_entry

    account = str(tx_container.get("Account", "")).strip()
    tx_hash = str(
        tx_container.get("hash") or raw_entry.get("hash") or ""
    ).strip()
    if not tx_hash:
        return []

    ledger_index_raw = raw_entry.get("ledger_index", tx_container.get("ledger_index"))
    try:
        ledger_index = int(ledger_index_raw) if ledger_index_raw is not None else 0
    except (TypeError, ValueError):
        ledger_index = 0

    memos = tx_container.get("Memos") or tx_container.get("memos") or []
    records: list[dict[str, Any]] = []

    for memo_wrapper in memos:
        memo = memo_wrapper
        while isinstance(memo, dict) and isinstance(memo.get("Memo"), dict):
            memo = memo["Memo"]
        if not isinstance(memo, dict):
            continue

        result = classify_memo(memo)
        if result is None:
            continue

        action_type, memo_schema, payload = result

        # Only index the first governance memo per transaction
        records.append({
            "tx_hash": tx_hash,
            "validator_address": account,
            "action_type": action_type,
            "memo_schema": memo_schema,
            "raw_payload": json.dumps(payload, separators=(",", ":")),
            "scores_json": extract_scores(action_type, payload),
            "timestamp": extract_timestamp(payload),
            "ledger_index": ledger_index,
        })
        break  # one governance memo per tx

    return records


def fetch_and_index(
    client: JsonRpcClient,
    conn: Any,
    account: str,
    *,
    forward: bool = False,
    page_limit: int = 200,
    max_pages: int = 0,
) -> int:
    """Fetch transactions via AccountTx and index governance memos. Returns new row count."""
    marker: Any = None
    total_inserted = 0
    pages_fetched = 0

    while True:
        request_kwargs: dict[str, Any] = {
            "account": account,
            "ledger_index_min": -1,
            "ledger_index_max": -1,
            "limit": page_limit,
            "forward": forward,
        }
        if marker is not None:
            request_kwargs["marker"] = marker

        try:
            response = client.request(AccountTx(**request_kwargs))
        except Exception as e:
            logger.error("AccountTx request failed for %s: %s", account, e)
            break

        txs = response.result.get("transactions", [])
        if not txs:
            break

        batch: list[dict[str, Any]] = []
        for raw_entry in txs:
            if isinstance(raw_entry, dict):
                batch.extend(process_transaction(raw_entry))

        new_rows = 0
        if batch:
            new_rows = db.insert_transactions_batch(conn, batch)
            total_inserted += new_rows

        pages_fetched += 1

        # For live polling (forward=False): stop if no new rows in this page
        if not forward and new_rows == 0 and batch:
            break

        marker = response.result.get("marker")
        if marker is None:
            break

        if max_pages > 0 and pages_fetched >= max_pages:
            break

    return total_inserted


def run_scanner(config: dict[str, Any]) -> None:
    """Continuous polling loop."""
    conn = db.get_connection(config["db_path"])
    db.init_schema(conn)
    client = JsonRpcClient(config["xrpl_rpc_url"])
    accounts = config["poll_accounts"]
    interval = config.get("poll_interval_seconds", 30)
    page_limit = config.get("page_limit", 200)

    logger.info("Starting scanner: %d accounts, %ds interval", len(accounts), interval)

    while True:
        for account in accounts:
            try:
                new = fetch_and_index(
                    client, conn, account,
                    forward=False, page_limit=page_limit, max_pages=3,
                )
                if new > 0:
                    logger.info("Indexed %d new transactions for %s", new, account)
            except Exception as e:
                logger.error("Error scanning %s: %s", account, e)
        time.sleep(interval)


def run_backfill(config: dict[str, Any], accounts: Optional[list[str]] = None) -> None:
    """One-shot historical scan."""
    conn = db.get_connection(config["db_path"])
    db.init_schema(conn)
    client = JsonRpcClient(config["xrpl_rpc_url"])
    target_accounts = accounts or config["poll_accounts"]
    page_limit = config.get("page_limit", 200)

    logger.info("Starting backfill for %d accounts", len(target_accounts))

    for account in target_accounts:
        logger.info("Backfilling %s ...", account)
        try:
            total = fetch_and_index(
                client, conn, account,
                forward=True, page_limit=page_limit, max_pages=0,
            )
            logger.info("Backfill complete for %s: %d records indexed", account, total)
        except Exception as e:
            logger.error("Backfill error for %s: %s", account, e)


def fetch_ledger_transactions(client: JsonRpcClient, ledger_index: int) -> list[dict[str, Any]]:
    """Fetch all transactions from a specific ledger."""
    from xrpl.models.requests import Ledger
    request = Ledger(
        ledger_index=ledger_index,
        transactions=True,
        expand=True,
    )
    try:
        response = client.request(request)
    except Exception as e:
        logger.error("Ledger request failed for index %d: %s", ledger_index, e)
        return []

    result = response.result
    ledger_data = result.get("ledger", {})
    txs = ledger_data.get("transactions", [])
    return txs if isinstance(txs, list) else []


def scan_ledger_range(
    client: JsonRpcClient,
    conn: Any,
    start_ledger: int,
    end_ledger: int,
) -> int:
    """Scan a range of ledgers for governance transactions. Returns new row count."""
    total_inserted = 0
    for idx in range(start_ledger, end_ledger + 1):
        txs = fetch_ledger_transactions(client, idx)
        if not txs:
            continue
        batch: list[dict[str, Any]] = []
        for raw_entry in txs:
            if isinstance(raw_entry, dict):
                batch.extend(process_transaction(raw_entry))
        if batch:
            new_rows = db.insert_transactions_batch(conn, batch)
            total_inserted += new_rows
        if idx % 1000 == 0:
            logger.info("Scanned through ledger %d, %d new records so far", idx, total_inserted)
    return total_inserted


def run_ledger_scanner(config: dict[str, Any]) -> None:
    """Continuous scanner that monitors all ledgers for governance transactions."""
    from xrpl.models.requests import Ledger as LedgerRequest
    conn = db.get_connection(config["db_path"])
    db.init_schema(conn)
    client = JsonRpcClient(config["xrpl_rpc_url"])
    interval = config.get("poll_interval_seconds", 30)

    # Get current ledger index
    response = client.request(LedgerRequest(ledger_index="validated"))
    current_ledger = response.result["ledger"]["ledger_index"]

    # Find the last ledger we've scanned (stored in a simple meta table)
    cur = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='scanner_meta'"
    )
    if cur.fetchone():
        cur = conn.execute("SELECT value FROM scanner_meta WHERE key='last_scanned_ledger'")
        row = cur.fetchone()
        last_scanned = int(row[0]) if row else current_ledger - 1
    else:
        conn.execute("CREATE TABLE scanner_meta (key TEXT PRIMARY KEY, value TEXT)")
        last_scanned = current_ledger - 1

    logger.info(
        "Starting ledger scanner: last_scanned=%d, current=%d",
        last_scanned, current_ledger,
    )

    # Backfill gap if needed
    if last_scanned < current_ledger - 1:
        gap = current_ledger - 1 - last_scanned
        logger.info("Backfilling %d ledger gap...", gap)
        scan_ledger_range(client, conn, last_scanned + 1, current_ledger - 1)
        conn.execute(
            "INSERT OR REPLACE INTO scanner_meta (key, value) VALUES (?, ?)",
            ("last_scanned_ledger", str(current_ledger - 1)),
        )
        conn.commit()

    logger.info("Ledger scanner caught up. Polling every %ds", interval)

    while True:
        try:
            response = client.request(LedgerRequest(ledger_index="validated"))
            new_current = response.result["ledger"]["ledger_index"]
        except Exception as e:
            logger.error("Failed to get current ledger: %s", e)
            time.sleep(interval)
            continue

        if new_current > last_scanned:
            new_rows = scan_ledger_range(client, conn, last_scanned + 1, new_current)
            if new_rows > 0:
                logger.info("Found %d new governance records in ledgers %d-%d", new_rows, last_scanned + 1, new_current)
            last_scanned = new_current
            conn.execute(
                "INSERT OR REPLACE INTO scanner_meta (key, value) VALUES (?, ?)",
                ("last_scanned_ledger", str(last_scanned)),
            )
            conn.commit()

        time.sleep(interval)


def run_ledger_backfill(config: dict[str, Any], start_ledger: int = 0) -> None:
    """One-shot historical backfill scanning all ledgers."""
    from xrpl.models.requests import Ledger as LedgerRequest
    conn = db.get_connection(config["db_path"])
    db.init_schema(conn)
    client = JsonRpcClient(config["xrpl_rpc_url"])

    # Ensure scanner_meta table exists
    conn.execute("CREATE TABLE IF NOT EXISTS scanner_meta (key TEXT PRIMARY KEY, value TEXT)")

    # Get current ledger
    response = client.request(LedgerRequest(ledger_index="validated"))
    current_ledger = response.result["ledger"]["ledger_index"]

    # Determine start
    if start_ledger == 0:
        # Find earliest existing record
        cur = conn.execute("SELECT MIN(ledger_index) FROM governance_transactions")
        row = cur.fetchone()
        start = int(row[0]) if row and row[0] else max(1, current_ledger - 500000)
    else:
        start = start_ledger

    logger.info("Starting ledger backfill from %d to %d", start, current_ledger)

    total = scan_ledger_range(client, conn, start, current_ledger)

    # Update scanner meta
    conn.execute(
        "INSERT OR REPLACE INTO scanner_meta (key, value) VALUES (?, ?)",
        ("last_scanned_ledger", str(current_ledger)),
    )
    conn.commit()
    logger.info("Ledger backfill complete: %d total records indexed", total)
