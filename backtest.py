#!/usr/bin/env python3
"""Governance parameter backtesting simulation engine.

Replays historical governance events from the Indexer SQLite database under
different parameter configurations, producing empirical evidence showing how
different thresholds would have changed outcomes.
"""

import json
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SimConfig:
    name: str
    jail_trigger_score: float   # Peer score threshold to trigger jail (negative, e.g. -0.3, -0.4, -0.5)
    warning_window: int         # Consecutive observations below threshold before jailing
    supermajority_pct: float    # Quorum % for amendment approval (e.g. 0.70, 0.80, 0.90)
    recovery_window: int        # Ledgers within which recovery counts as false positive


@dataclass
class SimResult:
    config_name: str
    total_jails: int = 0
    total_warnings: int = 0
    false_positives: int = 0
    fp_rate: float = 0.0
    amendments_passed: int = 0
    amendments_failed: int = 0
    network_churn: float = 0.0


DEFAULT_CONFIGS = [
    SimConfig("Conservative", jail_trigger_score=-0.5, warning_window=3, supermajority_pct=0.90, recovery_window=50),
    SimConfig("Current",      jail_trigger_score=-0.4, warning_window=2, supermajority_pct=0.80, recovery_window=30),
    SimConfig("Aggressive",   jail_trigger_score=-0.3, warning_window=1, supermajority_pct=0.70, recovery_window=15),
]


def load_timeline(conn: sqlite3.Connection) -> list[dict]:
    """Load all governance transactions ordered by ledger_index."""
    rows = conn.execute(
        "SELECT * FROM governance_transactions ORDER BY ledger_index ASC"
    ).fetchall()
    results = []
    for r in rows:
        d = dict(r)
        if d.get("scores_json"):
            d["scores_data"] = json.loads(d["scores_json"])
        if d.get("raw_payload"):
            d["payload_data"] = json.loads(d["raw_payload"])
        results.append(d)
    return results


def run_simulation(timeline: list[dict], config: SimConfig) -> SimResult:
    """Replay events with parameterized rules, return SimResult."""
    result = SimResult(config_name=config.name)

    # Per-validator tracking across health_signature events
    # keyed by peer wallet address
    peer_state: dict[str, dict] = defaultdict(lambda: {
        "consecutive_below": 0,   # consecutive observations below threshold
        "warned": False,
        "jailed": False,
        "jailed_at_ledger": None,
    })

    # Track UNL membership changes for churn calculation
    unl_members: set[str] = set()
    unl_changes = 0
    unl_snapshots = 0

    for event in timeline:
        action = event["action_type"]
        ledger = event["ledger_index"]

        if action == "health_signature":
            scores_data = event.get("scores_data", {})
            peer_scores = scores_data.get("peer_scores", [])

            for ps in peer_scores:
                wallet = ps["wallet"]
                score = ps["score"]
                state = peer_state[wallet]

                if score < config.jail_trigger_score:
                    # Below threshold
                    state["consecutive_below"] += 1

                    if state["jailed"]:
                        # Already jailed — check for recovery
                        pass
                    elif state["consecutive_below"] >= config.warning_window:
                        # Met warning window — jail
                        state["jailed"] = True
                        state["jailed_at_ledger"] = ledger
                        result.total_jails += 1
                    else:
                        # Not yet jailed — issue warning
                        if not state["warned"]:
                            state["warned"] = True
                            result.total_warnings += 1
                else:
                    # Score is OK
                    if state["jailed"]:
                        # Was jailed, now recovered — check if false positive
                        if state["jailed_at_ledger"] is not None:
                            ledgers_since = ledger - state["jailed_at_ledger"]
                            if ledgers_since <= config.recovery_window:
                                result.false_positives += 1
                        state["jailed"] = False
                        state["jailed_at_ledger"] = None

                    state["warned"] = False
                    state["consecutive_below"] = 0

        elif action == "amendment_proposal":
            payload = event.get("payload_data", {})
            agreement_ratio = payload.get("agreement_ratio", 0.0)
            amendment_action = payload.get("amendment_action", "")

            # Simulate quorum check with our threshold
            if agreement_ratio >= config.supermajority_pct:
                result.amendments_passed += 1
                # Track UNL membership changes
                if amendment_action == "add":
                    target = payload.get("target_validator_public_key", "")
                    if target not in unl_members:
                        unl_members.add(target)
                        unl_changes += 1
                elif amendment_action == "remove":
                    target = payload.get("target_validator_public_key", "")
                    if target in unl_members:
                        unl_members.discard(target)
                        unl_changes += 1
            else:
                result.amendments_failed += 1

            unl_snapshots += 1

        elif action == "amendment_receipt":
            # Receipts confirm what happened — we just reference for accuracy
            pass

    # Calculate derived metrics
    if result.total_jails > 0:
        result.fp_rate = result.false_positives / result.total_jails

    if unl_snapshots > 0:
        result.network_churn = (unl_changes / unl_snapshots) * 100

    return result


def format_comparison_table(configs: list[SimConfig], results: list[SimResult]) -> str:
    """Format results as a boxed ASCII comparison table with parameter values."""
    if not results:
        return "No results to display."

    # Column widths
    metric_w = 24
    col_w = 18

    def pad(s: str, w: int) -> str:
        return str(s).ljust(w)

    def center(s: str, w: int) -> str:
        return str(s).center(w)

    n = len(results)
    sep = "+" + "-" * metric_w + "+" + ("-" * col_w + "+") * n

    # Header
    lines = [
        sep,
        "|" + pad("", metric_w) + "|" + "|".join(center(c.name, col_w) for c in configs) + "|",
        sep,
    ]

    # Parameter rows
    param_rows = [
        ("jail_trigger_score",  lambda c: f"{c.jail_trigger_score}"),
        ("warning_window",      lambda c: str(c.warning_window)),
        ("supermajority_pct",   lambda c: f"{c.supermajority_pct:.0%}"),
        ("recovery_window",     lambda c: str(c.recovery_window)),
    ]
    for label, getter in param_rows:
        vals = "|".join(center(getter(c), col_w) for c in configs)
        lines.append("|" + pad(label, metric_w) + "|" + vals + "|")

    lines.append("=" * (metric_w + 1 + (col_w + 1) * n))

    # Metric rows
    metric_rows = [
        ("Total Jails",         lambda r: r.total_jails),
        ("Total Warnings",      lambda r: r.total_warnings),
        ("False Positives",     lambda r: r.false_positives),
        ("FP Rate",             lambda r: f"{r.fp_rate:.1%}"),
        ("Amendments Passed",   lambda r: r.amendments_passed),
        ("Amendments Failed",   lambda r: r.amendments_failed),
        ("Network Churn %",     lambda r: f"{r.network_churn:.1f}%"),
    ]

    for label, getter in metric_rows:
        vals = "|".join(center(getter(r), col_w) for r in results)
        lines.append("|" + pad(label, metric_w) + "|" + vals + "|")
        lines.append(sep)

    return "\n".join(lines)


def load_custom_configs(path: str) -> list[SimConfig]:
    """Load custom configurations from a JSON file."""
    with open(path) as f:
        data = json.load(f)

    configs = []
    for entry in data:
        configs.append(SimConfig(
            name=entry["name"],
            jail_trigger_score=entry["jail_trigger_score"],
            warning_window=entry["warning_window"],
            supermajority_pct=entry["supermajority_pct"],
            recovery_window=entry["recovery_window"],
        ))
    return configs


def run_backtest(db_path: str, config_path: Optional[str] = None) -> str:
    """Main entry point: run backtest and return formatted table."""
    import db

    conn = db.get_connection(db_path)
    db.init_schema(conn)

    configs = DEFAULT_CONFIGS
    if config_path:
        configs = load_custom_configs(config_path)

    timeline = load_timeline(conn)
    conn.close()

    if not timeline:
        return "No governance transactions found in database."

    results = []
    for config in configs:
        result = run_simulation(timeline, config)
        results.append(result)

    return format_comparison_table(configs, results)
