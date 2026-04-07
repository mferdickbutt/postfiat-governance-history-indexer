#!/usr/bin/env python3
"""Sentinel Module — Adversarial Validator Behavior Detection Engine.

Detects anomalous validator patterns (double-signing, rapid-fire proposals,
score oscillation) and emits Emergency Jail Recommendations via the existing
webhook pipeline.
"""

import hashlib
import json
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

import yaml

import db
import webhook_notifier

logger = logging.getLogger(__name__)

SENTINEL_VERSION = "1.0.0"

SEVERITY_MAP = {
    "warning": "high",
    "critical": "critical",
    "emergency": "critical",
}


@dataclass
class ValidatorWindow:
    recent_proposals: deque = field(default_factory=lambda: deque(maxlen=200))
    proposal_ledgers: deque = field(default_factory=lambda: deque(maxlen=200))
    score_history: deque = field(default_factory=lambda: deque(maxlen=200))


@dataclass
class SentinelState:
    validators: dict[str, ValidatorWindow] = field(default_factory=dict)
    last_processed_ledger: int = 0
    processed_tx_hashes: set[str] = field(default_factory=set)


def load_sentinel_config(path: str) -> dict[str, Any]:
    with open(path) as f:
        return yaml.safe_load(f)["sentinel"]


def _get_or_create_window(state: SentinelState, address: str) -> ValidatorWindow:
    if address not in state.validators:
        state.validators[address] = ValidatorWindow()
    return state.validators[address]


def _payload_hash(raw_payload: str) -> str:
    return hashlib.sha256(raw_payload.encode()).hexdigest()


def _extract_score_from_health(raw_payload_str: str, validator_address: str) -> Optional[float]:
    """Extract a validator's self-reported score from a health_signature tx."""
    try:
        payload = json.loads(raw_payload_str)
    except (json.JSONDecodeError, TypeError):
        return None

    peer_scores = payload.get("peer_scores", [])
    if isinstance(peer_scores, list):
        for entry in peer_scores:
            if isinstance(entry, dict):
                node = entry.get("node_validator") or entry.get("node_wallet") or entry.get("address")
                if node == validator_address:
                    score = entry.get("score")
                    if score is not None:
                        try:
                            return float(score)
                        except (TypeError, ValueError):
                            pass

    if peer_scores and isinstance(peer_scores, list):
        first = peer_scores[0]
        if isinstance(first, dict):
            score = first.get("score")
            if score is not None:
                try:
                    return float(score)
                except (TypeError, ValueError):
                    pass

    return None


def _extract_score_from_proposal(raw_payload_str: str) -> Optional[float]:
    """Extract avg_score from an amendment_proposal tx."""
    try:
        payload = json.loads(raw_payload_str)
    except (json.JSONDecodeError, TypeError):
        return None
    summary = payload.get("score_summary", {})
    if isinstance(summary, dict):
        avg = summary.get("avg_score")
        if avg is not None:
            try:
                return float(avg)
            except (TypeError, ValueError):
                pass
    return None


def check_double_signing(
    window: ValidatorWindow, tx: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Pattern 1: Detect duplicate amendment proposals (double-signing)."""
    cfg = config.get("double_sign", {})
    if not cfg.get("enabled", True):
        return []

    ledger_window = cfg.get("ledger_window", 5)
    min_occurrences = cfg.get("min_occurrences", 2)
    ledger_index = tx["ledger_index"]
    raw_hash = _payload_hash(tx["raw_payload"])

    matches = [
        (li, ph, th, ts)
        for li, ph, th, ts in window.recent_proposals
        if ph == raw_hash and (ledger_index - li) <= ledger_window
    ]

    total = len(matches) + 1

    if total >= min_occurrences:
        txs_evidence = [
            {"tx_hash": th, "ledger_index": li, "timestamp": ts}
            for li, ph, th, ts in matches
        ]
        txs_evidence.append({
            "tx_hash": tx["tx_hash"],
            "ledger_index": ledger_index,
            "timestamp": tx["timestamp"],
        })

        if total >= 3:
            severity = "critical"
        else:
            severity = "warning"

        description = (
            f"Validator {tx['validator_address']} submitted {total} identical amendment proposals "
            f"(payload hash {raw_hash[:16]}...) within {ledger_window} ledgers"
        )

        return [{
            "pattern_type": "double_signing",
            "severity": severity,
            "evidence": {
                "description": description,
                "transactions": txs_evidence,
                "detection_details": {
                    "payload_hash": raw_hash,
                    "occurrence_count": total,
                    "ledger_window": ledger_window,
                },
            },
        }]

    return []


def check_rapid_fire(
    window: ValidatorWindow, tx: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Pattern 2: Detect rapid-fire amendment proposals."""
    cfg = config.get("rapid_fire", {})
    if not cfg.get("enabled", True):
        return []

    max_proposals = cfg.get("max_proposals", 3)
    ledger_window = cfg.get("ledger_window", 50)
    ledger_index = tx["ledger_index"]

    while window.proposal_ledgers and (ledger_index - window.proposal_ledgers[0][0]) > ledger_window:
        window.proposal_ledgers.popleft()

    count = len(window.proposal_ledgers) + 1

    if count > max_proposals:
        txs_evidence = [
            {"tx_hash": th, "ledger_index": li, "timestamp": ts}
            for li, th, ts in window.proposal_ledgers
        ]
        txs_evidence.append({
            "tx_hash": tx["tx_hash"],
            "ledger_index": ledger_index,
            "timestamp": tx["timestamp"],
        })

        if count > max_proposals * 2:
            severity = "critical"
        else:
            severity = "warning"

        description = (
            f"Validator {tx['validator_address']} submitted {count} amendment proposals "
            f"within {ledger_window} ledgers (threshold: {max_proposals})"
        )

        return [{
            "pattern_type": "rapid_fire_proposals",
            "severity": severity,
            "evidence": {
                "description": description,
                "transactions": txs_evidence,
                "detection_details": {
                    "proposal_count": count,
                    "max_proposals": max_proposals,
                    "ledger_window": ledger_window,
                },
            },
        }]

    return []


def check_score_oscillation(
    window: ValidatorWindow, tx: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Pattern 3: Detect anomalous score swings."""
    cfg = config.get("score_oscillation", {})
    if not cfg.get("enabled", True):
        return []

    threshold = cfg.get("threshold", 1.0)
    score = _extract_score_from_health(tx["raw_payload"], tx["validator_address"])
    if score is None:
        return []

    if not window.score_history:
        return []

    prev_li, prev_score, prev_th, prev_ts = window.score_history[-1]
    delta = abs(score - prev_score)

    if delta > threshold:
        severity = "warning"
        if delta > threshold * 2:
            severity = "emergency"
        elif delta > threshold * 1.5:
            severity = "critical"

        txs_evidence = [
            {"tx_hash": prev_th, "ledger_index": prev_li, "timestamp": prev_ts},
            {"tx_hash": tx["tx_hash"], "ledger_index": tx["ledger_index"], "timestamp": tx["timestamp"]},
        ]

        description = (
            f"Validator {tx['validator_address']} score oscillated from {prev_score:+.3f} to {score:+.3f} "
            f"(delta={delta:.3f}, threshold={threshold})"
        )

        return [{
            "pattern_type": "score_oscillation",
            "severity": severity,
            "evidence": {
                "description": description,
                "transactions": txs_evidence,
                "detection_details": {
                    "previous_score": prev_score,
                    "current_score": score,
                    "delta": delta,
                    "threshold": threshold,
                },
            },
        }]

    return []


def emit_jail_recommendation(
    alert: dict[str, Any], tx: dict[str, Any], webhooks: list[dict[str, Any]]
) -> None:
    """Build and dispatch an Emergency Jail Recommendation payload."""
    payload = {
        "event_type": "emergency_jail_recommendation",
        "offending_validator_address": tx["validator_address"],
        "pattern_type": alert["pattern_type"],
        "severity": alert["severity"],
        "evidence_summary": alert["evidence"],
        "detection_timestamp": datetime.now(timezone.utc).isoformat(),
        "sentinel_version": SENTINEL_VERSION,
    }

    webhook_severity = SEVERITY_MAP.get(alert["severity"], "high")
    print(json.dumps(payload, indent=2))
    logger.info(
        "JAIL RECOMMENDATION: %s %s severity=%s validator=%s",
        alert["pattern_type"],
        tx["tx_hash"][:12],
        alert["severity"],
        tx["validator_address"],
    )
    webhook_notifier.dispatch_event(payload, webhook_severity, webhooks)


def ingest_transaction(
    state: SentinelState,
    tx: dict[str, Any],
    config: dict[str, Any],
    webhooks: list[dict[str, Any]],
    suppress_alerts: bool = False,
) -> list[dict[str, Any]]:
    """Core ingestion pipeline: dedup, detect, alert."""
    tx_hash = tx["tx_hash"]
    if tx_hash in state.processed_tx_hashes:
        return []

    state.processed_tx_hashes.add(tx_hash)

    address = tx["validator_address"]
    window = _get_or_create_window(state, address)
    action = tx.get("action_type", "")
    ledger_index = tx["ledger_index"]
    timestamp = tx["timestamp"]

    alerts: list[dict[str, Any]] = []

    if action == "amendment_proposal":
        # Run checks BEFORE appending to windows (avoid self-matching)
        alerts.extend(check_double_signing(window, tx, config))
        alerts.extend(check_rapid_fire(window, tx, config))

        # Now record in sliding windows
        raw_hash = _payload_hash(tx["raw_payload"])
        window.recent_proposals.append((ledger_index, raw_hash, tx_hash, timestamp))
        window.proposal_ledgers.append((ledger_index, tx_hash, timestamp))

        # Prune old proposals outside double_sign ledger_window
        ds_cfg = config.get("double_sign", {})
        ds_window = ds_cfg.get("ledger_window", 5)
        while window.recent_proposals and (ledger_index - window.recent_proposals[0][0]) > ds_window:
            window.recent_proposals.popleft()

    elif action == "health_signature":
        # Run check BEFORE appending to history
        alerts.extend(check_score_oscillation(window, tx, config))

        # Now record score
        score = _extract_score_from_health(tx["raw_payload"], address)
        if score is not None:
            window.score_history.append((ledger_index, score, tx_hash, timestamp))

    if tx["ledger_index"] > state.last_processed_ledger:
        state.last_processed_ledger = tx["ledger_index"]

    if alerts and not suppress_alerts:
        for alert in alerts:
            emit_jail_recommendation(alert, tx, webhooks)

    return alerts


def run_realtime(db_path: str, config: dict[str, Any], sentinel_config_path: str) -> None:
    """Real-time daemon: warmup then poll for new ledgers."""
    s_cfg = load_sentinel_config(sentinel_config_path)
    poll_interval = s_cfg.get("poll_interval", 5)
    warmup_window = s_cfg.get("warmup_ledger_window", 500)
    wh_cfg = webhook_notifier.load_webhook_config(
        s_cfg.get("webhook", {}).get("config_path", "webhook_config.yaml")
    )
    webhooks = wh_cfg.get("webhooks", [])

    conn = db.get_connection(db_path)

    state = SentinelState()

    max_row = conn.execute("SELECT MAX(ledger_index) FROM governance_transactions").fetchone()
    max_ledger = max_row[0] if max_row and max_row[0] else 0
    warmup_start = max(0, max_ledger - warmup_window)

    logger.info("Sentinel warming up: loading ledgers %d-%d", warmup_start, max_ledger)
    rows = conn.execute(
        "SELECT * FROM governance_transactions WHERE ledger_index >= ? ORDER BY ledger_index ASC",
        (warmup_start,),
    ).fetchall()

    for row in rows:
        ingest_transaction(state, dict(row), s_cfg, webhooks, suppress_alerts=True)

    state.last_processed_ledger = max_ledger
    logger.info(
        "Warmup complete. Processed %d transactions. Monitoring from ledger %d",
        len(rows),
        state.last_processed_ledger,
    )

    while True:
        try:
            new_rows = conn.execute(
                "SELECT * FROM governance_transactions WHERE ledger_index > ? ORDER BY ledger_index ASC",
                (state.last_processed_ledger,),
            ).fetchall()

            for row in new_rows:
                tx = dict(row)
                alerts = ingest_transaction(state, tx, s_cfg, webhooks)
                if alerts:
                    for a in alerts:
                        logger.info("ALERT: %s (%s)", a["pattern_type"], a["severity"])
        except Exception as e:
            logger.error("Error in sentinel poll: %s", e)

        time.sleep(poll_interval)


def run_replay(
    db_path: str, config: dict[str, Any], sentinel_config_path: str,
    start_ledger: int, end_ledger: int
) -> list[dict[str, Any]]:
    """Replay mode: scan a ledger range and report all alerts."""
    s_cfg = load_sentinel_config(sentinel_config_path)
    wh_cfg = webhook_notifier.load_webhook_config(
        s_cfg.get("webhook", {}).get("config_path", "webhook_config.yaml")
    )
    webhooks = wh_cfg.get("webhooks", [])

    conn = db.get_connection(db_path)
    state = SentinelState()

    rows = conn.execute(
        "SELECT * FROM governance_transactions WHERE ledger_index BETWEEN ? AND ? ORDER BY ledger_index ASC",
        (start_ledger, end_ledger),
    ).fetchall()

    logger.info("Replaying %d transactions from ledger %d to %d", len(rows), start_ledger, end_ledger)

    all_alerts: list[dict[str, Any]] = []
    for row in rows:
        tx = dict(row)
        alerts = ingest_transaction(state, tx, s_cfg, webhooks)
        all_alerts.extend(alerts)

    pattern_counts: dict[str, int] = {}
    for a in all_alerts:
        pt = a["pattern_type"]
        pattern_counts[pt] = pattern_counts.get(pt, 0) + 1

    print()
    print("=== Sentinel Replay Summary ===")
    print(f"Range: ledger {start_ledger} - {end_ledger}")
    print(f"Transactions scanned: {len(rows)}")
    print(f"Total alerts: {len(all_alerts)}")
    for pt, count in sorted(pattern_counts.items()):
        print(f"  {pt}: {count}")
    print("=" * 35)

    return all_alerts


def main_sentinel(
    db_path: str, config: dict[str, Any],
    mode: str, sentinel_config_path: str,
    start_ledger: Optional[int] = None, end_ledger: Optional[int] = None,
) -> None:
    if mode == "realtime":
        run_realtime(db_path, config, sentinel_config_path)
    elif mode == "replay":
        if start_ledger is None or end_ledger is None:
            print("Error: --start-ledger and --end-ledger required for replay mode")
            return
        run_replay(db_path, config, sentinel_config_path, start_ledger, end_ledger)
    else:
        print(f"Error: unknown mode '{mode}'. Use 'realtime' or 'replay'.")
