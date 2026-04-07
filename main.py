#!/usr/bin/env python3
"""CLI entry point: run api | scanner | backfill | ledger-scanner | ledger-backfill | webhooks | backtest | sentinel"""

import argparse
import json
import logging
import sys
from pathlib import Path

import db
import scanner
import webhook_notifier
import backtest

DEFAULT_CONFIG_PATH = Path(__file__).parent / "config.json"


def load_config(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def cmd_api(config: dict) -> None:
    import uvicorn
    import api

    conn = db.get_connection(config["db_path"])
    db.init_schema(conn)
    api.set_conn(conn)
    uvicorn.run(
        api.app,
        host=config.get("api_host", "0.0.0.0"),
        port=config.get("api_port", 3002),
    )


def cmd_scanner(config: dict) -> None:
    scanner.run_scanner(config)


def cmd_backfill(config: dict, accounts: list[str] | None) -> None:
    scanner.run_backfill(config, accounts=accounts)


def cmd_ledger_scanner(config: dict) -> None:
    scanner.run_ledger_scanner(config)


def cmd_ledger_backfill(config: dict, start_ledger: int) -> None:
    scanner.run_ledger_backfill(config, start_ledger=start_ledger)


def cmd_webhooks(config: dict, webhook_config_path: str) -> None:
    webhook_notifier.run_webhooks({"webhook_config_path": webhook_config_path})


def cmd_backtest(config: dict, bt_config_path: str | None) -> None:
    table = backtest.run_backtest(config["db_path"], config_path=bt_config_path)
    print(table)


def cmd_sentinel(config: dict, args) -> None:
    import sentinel
    sentinel.main_sentinel(
        db_path=config["db_path"],
        config=config,
        mode=args.mode,
        sentinel_config_path=args.sentinel_config,
        start_ledger=args.start_ledger,
        end_ledger=args.end_ledger,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="PostFiat Governance History Indexer")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("api", help="Start the REST API server")
    sub.add_parser("scanner", help="Start the continuous account-based scanner")
    sub.add_parser("ledger-scanner", help="Start the continuous ledger-wide scanner")

    bf = sub.add_parser("backfill", help="Run one-shot account-based backfill")
    bf.add_argument("--accounts", nargs="*", help="Override accounts to scan")

    lb = sub.add_parser("ledger-backfill", help="Run one-shot ledger-wide backfill")
    lb.add_argument("--start", type=int, default=0, help="Start ledger index (0=auto)")

    wh = sub.add_parser("webhooks", help="Start the webhook notifier")
    wh.add_argument(
        "--webhook-config",
        default="webhook_config.yaml",
        help="Path to webhook_config.yaml",
    )

    bt = sub.add_parser("backtest", help="Run governance parameter backtest simulation")
    bt.add_argument("--bt-config", default=None, help="Path to custom config JSON")

    st = sub.add_parser("sentinel", help="Start the sentinel adversarial detection module")
    st.add_argument("--mode", choices=["realtime", "replay"], default="realtime", help="Detection mode")
    st.add_argument("--start-ledger", type=int, default=None, help="Start ledger for replay mode")
    st.add_argument("--end-ledger", type=int, default=None, help="End ledger for replay mode")
    st.add_argument("--sentinel-config", default="sentinel_config.yaml", help="Path to sentinel_config.yaml")

    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    config = load_config(args.config)

    if args.command == "api":
        cmd_api(config)
    elif args.command == "scanner":
        cmd_scanner(config)
    elif args.command == "backfill":
        cmd_backfill(config, args.accounts)
    elif args.command == "ledger-scanner":
        cmd_ledger_scanner(config)
    elif args.command == "ledger-backfill":
        cmd_ledger_backfill(config, args.start)
    elif args.command == "webhooks":
        cmd_webhooks(config, args.webhook_config)
    elif args.command == "backtest":
        cmd_backtest(config, args.bt_config)
    elif args.command == "sentinel":
        cmd_sentinel(config, args)


if __name__ == "__main__":
    main()
