#!/usr/bin/env python3
"""Webhook notifier: polls the governance API and dispatches events to configured webhooks."""

import argparse
import json
import logging
import os
import tempfile
import time
from typing import Any, Optional

import requests
import yaml

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"info": 0, "high": 1, "critical": 2}
SEVERITY_COLORS_DISCORD = {"info": 0x3498DB, "high": 0xE67E22, "critical": 0xE74C3C}
SEVERITY_EMOJI_SLACK = {
    "info": "\u2139\ufe0f",
    "high": "\u26a0\ufe0f",
    "critical": "\U0001f6a8",
}

MAX_SEEN_HASHES = 500


def load_webhook_config(path: str) -> dict[str, Any]:
    with open(path) as f:
        cfg = yaml.safe_load(f)
    cfg.setdefault("api_base_url", "http://localhost:3002")
    cfg.setdefault("poll_interval_seconds", 15)
    cfg.setdefault("cursor_path", "data/webhook_cursor.json")
    cfg.setdefault("quorum_threshold", 0.8)
    cfg.setdefault("webhooks", [])
    return cfg


def load_cursor(path: str) -> dict[str, Any]:
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return {"last_timestamp": None, "seen_hashes": []}


def save_cursor(path: str, cursor: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path) or ".", suffix=".tmp")
    try:
        with os.fdopen(tmp_fd, "w") as f:
            json.dump(cursor, f, indent=2)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def classify_event(event: dict[str, Any], quorum_threshold: float) -> str:
    action = event.get("action_type", "")
    if action == "amendment_receipt":
        return "critical"
    if action == "amendment_proposal":
        scores = event.get("scores_json")
        if isinstance(scores, str):
            try:
                scores = json.loads(scores)
            except (json.JSONDecodeError, TypeError):
                scores = {}
        ratio = 0.0
        if isinstance(scores, dict):
            try:
                ratio = float(scores.get("agreement_ratio", 0))
            except (TypeError, ValueError):
                pass
        if ratio >= quorum_threshold:
            return "critical"
        return "high"
    if action in ("health_signature", "unl_vote"):
        return "info"
    return "info"


def _extract_score_fields(event: dict[str, Any]) -> list[dict[str, str]]:
    scores = event.get("scores_json")
    if isinstance(scores, str):
        try:
            scores = json.loads(scores)
        except (json.JSONDecodeError, TypeError):
            return []
    if not isinstance(scores, dict):
        return []
    fields = []
    for key, value in list(scores.items())[:3]:
        val_str = json.dumps(value) if not isinstance(value, str) else value
        if len(val_str) > 100:
            val_str = val_str[:97] + "..."
        fields.append({"name": key, "value": val_str, "inline": True})
    return fields


def format_discord_payload(event: dict[str, Any], severity: str) -> dict[str, Any]:
    color = SEVERITY_COLORS_DISCORD.get(severity, 0x3498DB)
    fields = [
        {
            "name": "Action",
            "value": event.get("action_type", "unknown"),
            "inline": True,
        },
        {
            "name": "Validator",
            "value": event.get("validator_address", "unknown"),
            "inline": True,
        },
        {
            "name": "Timestamp",
            "value": event.get("timestamp", "unknown"),
            "inline": True,
        },
    ]
    fields.extend(_extract_score_fields(event))
    embed = {
        "title": "[{}] Governance Event".format(severity.upper()),
        "color": color,
        "fields": fields,
        "footer": {"text": "tx_hash: {}".format(event.get("tx_hash", "n/a"))},
    }
    return {"embeds": [embed]}


def format_slack_payload(event: dict[str, Any], severity: str) -> dict[str, Any]:
    emoji = SEVERITY_EMOJI_SLACK.get(severity, "\u2139\ufe0f")
    score_fields = _extract_score_fields(event)
    blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": "{} [{}] Governance Event".format(emoji, severity.upper()),
            },
        },
        {
            "type": "section",
            "fields": [
                {
                    "type": "mrkdwn",
                    "text": "*Action:* `{}`".format(
                        event.get("action_type", "unknown")
                    ),
                },
                {
                    "type": "mrkdwn",
                    "text": "*Validator:* `{}`".format(
                        event.get("validator_address", "unknown")
                    ),
                },
                {
                    "type": "mrkdwn",
                    "text": "*Timestamp:* {}".format(event.get("timestamp", "unknown")),
                },
            ],
        },
    ]
    if score_fields:
        slack_fields = []
        for sf in score_fields:
            slack_fields.append(
                {"type": "mrkdwn", "text": "*{}:* `{}`".format(sf["name"], sf["value"])}
            )
        blocks.append({"type": "section", "fields": slack_fields})
    blocks.append(
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": "tx_hash: `{}`".format(event.get("tx_hash", "n/a")),
                }
            ],
        }
    )
    return {"blocks": blocks}


def format_generic_payload(event: dict[str, Any], severity: str) -> dict[str, Any]:
    return {
        "service": "governance-history-indexer",
        "severity": severity,
        "event": event,
    }


def send_webhook(
    url: str, payload: dict[str, Any], max_retries: int = 3, base_delay: float = 1.0
) -> bool:
    for attempt in range(max_retries):
        try:
            resp = requests.post(url, json=payload, timeout=10)
            if resp.status_code < 400:
                logger.info(
                    "Webhook delivered to %s (status=%d)", url, resp.status_code
                )
                return True
            logger.warning(
                "Webhook %s returned %d (attempt %d/%d)",
                url,
                resp.status_code,
                attempt + 1,
                max_retries,
            )
        except requests.RequestException as e:
            logger.warning(
                "Webhook %s failed: %s (attempt %d/%d)",
                url,
                e,
                attempt + 1,
                max_retries,
            )
        if attempt < max_retries - 1:
            delay = base_delay * (2**attempt)
            time.sleep(delay)
    logger.error("Webhook %s failed after %d attempts", url, max_retries)
    return False


def dispatch_event(
    event: dict[str, Any], severity: str, webhooks: list[dict[str, Any]]
) -> None:
    for wh in webhooks:
        if not wh.get("enabled", False):
            continue
        min_sev = wh.get("min_severity", "info")
        if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER.get(min_sev, 0):
            continue
        wh_type = wh.get("type", "generic")
        if wh_type == "discord":
            payload = format_discord_payload(event, severity)
        elif wh_type == "slack":
            payload = format_slack_payload(event, severity)
        else:
            payload = format_generic_payload(event, severity)
        url = wh.get("url", "")
        if url:
            send_webhook(url, payload)


def poll_new_events(api_base_url: str, cursor: dict[str, Any]) -> list[dict[str, Any]]:
    last_ts = cursor.get("last_timestamp")
    seen: set[str] = set(cursor.get("seen_hashes", []))
    params: dict[str, Any] = {"page_size": 200}
    if last_ts:
        params["from_ts"] = last_ts
    try:
        resp = requests.get(
            "{}/governance".format(api_base_url), params=params, timeout=15
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        logger.error("Failed to poll API: %s", e)
        return []
    data = resp.json().get("data", [])
    new_events = []
    for ev in data:
        tx_hash = ev.get("tx_hash", "")
        if tx_hash and tx_hash in seen:
            continue
        if tx_hash:
            seen.add(tx_hash)
        new_events.append(ev)
    new_events.reverse()
    return new_events


def run_webhooks(config: dict[str, Any]) -> None:
    wh_config = load_webhook_config(
        config.get("webhook_config_path", "webhook_config.yaml")
    )
    api_base_url = wh_config["api_base_url"]
    poll_interval = wh_config["poll_interval_seconds"]
    cursor_path = wh_config["cursor_path"]
    quorum_threshold = wh_config["quorum_threshold"]
    webhooks = wh_config["webhooks"]

    cursor = load_cursor(cursor_path)
    first_run = cursor.get("last_timestamp") is None

    if first_run:
        logger.info(
            "First run detected. Fetching latest events to set cursor without dispatching."
        )
        events = poll_new_events(api_base_url, cursor)
        if events:
            latest_ts = events[-1].get("timestamp")
            seen_hashes = [ev.get("tx_hash", "") for ev in events if ev.get("tx_hash")]
            cursor = {
                "last_timestamp": latest_ts,
                "seen_hashes": seen_hashes[-MAX_SEEN_HASHES:],
            }
            save_cursor(cursor_path, cursor)
            logger.info(
                "Cursor initialized at %s (%d events skipped).", latest_ts, len(events)
            )
        else:
            cursor = {"last_timestamp": None, "seen_hashes": []}
            save_cursor(cursor_path, cursor)
            logger.info("No events found. Cursor initialized empty.")
    else:
        logger.info(
            "Resuming from cursor: last_timestamp=%s", cursor.get("last_timestamp")
        )

    logger.info(
        "Webhook notifier running. Polling every %ds against %s",
        poll_interval,
        api_base_url,
    )

    while True:
        try:
            events = poll_new_events(api_base_url, cursor)
            if events:
                for ev in events:
                    severity = classify_event(ev, quorum_threshold)
                    logger.info(
                        "Dispatching event %s (%s) severity=%s",
                        ev.get("tx_hash", "?")[:12],
                        ev.get("action_type", "?"),
                        severity,
                    )
                    dispatch_event(ev, severity, webhooks)
                latest_ts = events[-1].get("timestamp")
                seen_hashes = list(cursor.get("seen_hashes", []))
                for ev in events:
                    h = ev.get("tx_hash", "")
                    if h and h not in seen_hashes:
                        seen_hashes.append(h)
                seen_hashes = seen_hashes[-MAX_SEEN_HASHES:]
                cursor = {"last_timestamp": latest_ts, "seen_hashes": seen_hashes}
                save_cursor(cursor_path, cursor)
        except Exception as e:
            logger.error("Error in poll cycle: %s", e)
        time.sleep(poll_interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Governance webhook notifier")
    parser.add_argument(
        "--config", default="webhook_config.yaml", help="Path to webhook_config.yaml"
    )
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    run_webhooks({"webhook_config_path": args.config})
