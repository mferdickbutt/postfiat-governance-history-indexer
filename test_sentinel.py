#!/usr/bin/env python3
"""Test harness for Sentinel Module - injects adversarial transactions and verifies detection."""

import json
import sqlite3
import unittest
from unittest.mock import patch

import db
import sentinel
from sentinel import (
    SentinelState, ValidatorWindow, ingest_transaction,
    check_double_signing, check_rapid_fire, check_score_oscillation,
    _payload_hash, _extract_score_from_health,
)


TEST_CONFIG = {
    "poll_interval": 5,
    "warmup_ledger_window": 500,
    "double_sign": {
        "enabled": True,
        "ledger_window": 5,
        "min_occurrences": 2,
    },
    "rapid_fire": {
        "enabled": True,
        "max_proposals": 3,
        "ledger_window": 50,
    },
    "score_oscillation": {
        "enabled": True,
        "threshold": 1.0,
    },
    "webhook": {
        "config_path": "webhook_config.yaml",
    },
}

SCHEMA_SQL = """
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


def _make_tx(
    tx_hash: str,
    validator: str = "rTestValidator1",
    action_type: str = "amendment_proposal",
    raw_payload: str = '{"test": true}',
    scores_json: str | None = None,
    ledger_index: int = 1000,
    timestamp: str = "2026-04-01T12:00:00+00:00",
) -> dict:
    return {
        "tx_hash": tx_hash,
        "validator_address": validator,
        "action_type": action_type,
        "memo_schema": "governance",
        "raw_payload": raw_payload,
        "scores_json": scores_json,
        "timestamp": timestamp,
        "ledger_index": ledger_index,
    }


class TestDoubleSignDetection(unittest.TestCase):
    def test_double_sign_triggers_alert(self):
        state = SentinelState()
        payload = '{"amendment_id": "abc123", "data": "test proposal"}'
        tx1 = _make_tx("tx_double_1", ledger_index=1000, raw_payload=payload)
        tx2 = _make_tx("tx_double_2", ledger_index=1002, raw_payload=payload)

        alerts1 = ingest_transaction(state, tx1, TEST_CONFIG, [], suppress_alerts=True)
        alerts2 = ingest_transaction(state, tx2, TEST_CONFIG, [], suppress_alerts=True)

        self.assertEqual(len(alerts1), 0, "First occurrence should not trigger")
        self.assertEqual(len(alerts2), 1, "Second occurrence should trigger double_signing")
        self.assertEqual(alerts2[0]["pattern_type"], "double_signing")
        self.assertEqual(alerts2[0]["severity"], "warning")

    def test_double_sign_three_critical(self):
        state = SentinelState()
        payload = '{"amendment_id": "xyz789"}'
        tx1 = _make_tx("tx_tri_1", ledger_index=1000, raw_payload=payload)
        tx2 = _make_tx("tx_tri_2", ledger_index=1001, raw_payload=payload)
        tx3 = _make_tx("tx_tri_3", ledger_index=1003, raw_payload=payload)

        ingest_transaction(state, tx1, TEST_CONFIG, [], suppress_alerts=True)
        ingest_transaction(state, tx2, TEST_CONFIG, [], suppress_alerts=True)
        alerts3 = ingest_transaction(state, tx3, TEST_CONFIG, [], suppress_alerts=True)

        double_alerts = [a for a in alerts3 if a["pattern_type"] == "double_signing"]
        self.assertTrue(len(double_alerts) > 0)
        self.assertEqual(double_alerts[0]["severity"], "critical")

    def test_no_alert_different_payloads(self):
        state = SentinelState()
        tx1 = _make_tx("tx_diff_1", ledger_index=1000, raw_payload='{"a": 1}')
        tx2 = _make_tx("tx_diff_2", ledger_index=1001, raw_payload='{"a": 2}')

        ingest_transaction(state, tx1, TEST_CONFIG, [], suppress_alerts=True)
        alerts2 = ingest_transaction(state, tx2, TEST_CONFIG, [], suppress_alerts=True)

        double_alerts = [a for a in alerts2 if a["pattern_type"] == "double_signing"]
        self.assertEqual(len(double_alerts), 0, "Different payloads should not trigger double_signing")

    def test_no_alert_outside_window(self):
        state = SentinelState()
        payload = '{"same": "payload"}'
        tx1 = _make_tx("tx_window_1", ledger_index=1000, raw_payload=payload)
        tx2 = _make_tx("tx_window_2", ledger_index=1020, raw_payload=payload)

        ingest_transaction(state, tx1, TEST_CONFIG, [], suppress_alerts=True)
        alerts2 = ingest_transaction(state, tx2, TEST_CONFIG, [], suppress_alerts=True)

        double_alerts = [a for a in alerts2 if a["pattern_type"] == "double_signing"]
        self.assertEqual(len(double_alerts), 0, "Outside ledger window should not trigger")


class TestRapidFireDetection(unittest.TestCase):
    def test_rapid_fire_triggers_alert(self):
        state = SentinelState()
        alerts = []
        for i in range(4):
            tx = _make_tx(
                f"tx_rapid_{i}",
                ledger_index=1000 + i * 10,
                raw_payload=f'{{"proposal": {i}}}',
            )
            alerts = ingest_transaction(state, tx, TEST_CONFIG, [], suppress_alerts=True)

        self.assertTrue(len(alerts) >= 1)
        rapid_alerts = [a for a in alerts if a["pattern_type"] == "rapid_fire_proposals"]
        self.assertEqual(len(rapid_alerts), 1)
        self.assertEqual(rapid_alerts[0]["severity"], "warning")

    def test_rapid_fire_critical_at_2x(self):
        state = SentinelState()
        all_alerts = []
        for i in range(7):
            tx = _make_tx(
                f"tx_rapid_crit_{i}",
                ledger_index=1000 + i * 5,
                raw_payload=f'{{"proposal": {i}}}',
            )
            alerts = ingest_transaction(state, tx, TEST_CONFIG, [], suppress_alerts=True)
            all_alerts.extend(alerts)

        rapid_alerts = [a for a in all_alerts if a["pattern_type"] == "rapid_fire_proposals"]
        critical = [a for a in rapid_alerts if a["severity"] == "critical"]
        self.assertTrue(len(critical) > 0, "Should have critical alerts at >2x threshold")

    def test_no_alert_under_threshold(self):
        state = SentinelState()
        all_alerts = []
        for i in range(3):
            tx = _make_tx(
                f"tx_under_{i}",
                ledger_index=1000 + i * 10,
                raw_payload=f'{{"proposal": {i}}}',
            )
            alerts = ingest_transaction(state, tx, TEST_CONFIG, [], suppress_alerts=True)
            all_alerts.extend(alerts)

        rapid_alerts = [a for a in all_alerts if a["pattern_type"] == "rapid_fire_proposals"]
        self.assertEqual(len(rapid_alerts), 0, "At threshold should not trigger")


class TestScoreOscillation(unittest.TestCase):
    def test_score_oscillation_triggers(self):
        state = SentinelState()
        payload_good = json.dumps({
            "peer_scores": [{"node_validator": "rTestValidator1", "score": 0.9}]
        })
        payload_bad = json.dumps({
            "peer_scores": [{"node_validator": "rTestValidator1", "score": -0.7}]
        })

        tx1 = _make_tx("tx_osc_1", action_type="health_signature", ledger_index=1000, raw_payload=payload_good)
        tx2 = _make_tx("tx_osc_2", action_type="health_signature", ledger_index=1005, raw_payload=payload_bad)

        ingest_transaction(state, tx1, TEST_CONFIG, [], suppress_alerts=True)
        alerts = ingest_transaction(state, tx2, TEST_CONFIG, [], suppress_alerts=True)

        self.assertTrue(len(alerts) >= 1)
        osc_alerts = [a for a in alerts if a["pattern_type"] == "score_oscillation"]
        self.assertEqual(len(osc_alerts), 1)
        self.assertEqual(osc_alerts[0]["severity"], "critical")

    def test_small_delta_no_alert(self):
        state = SentinelState()
        p1 = json.dumps({"peer_scores": [{"node_validator": "rTestValidator1", "score": 0.5}]})
        p2 = json.dumps({"peer_scores": [{"node_validator": "rTestValidator1", "score": 0.6}]})

        tx1 = _make_tx("tx_small_1", action_type="health_signature", ledger_index=1000, raw_payload=p1)
        tx2 = _make_tx("tx_small_2", action_type="health_signature", ledger_index=1005, raw_payload=p2)

        ingest_transaction(state, tx1, TEST_CONFIG, [], suppress_alerts=True)
        alerts = ingest_transaction(state, tx2, TEST_CONFIG, [], suppress_alerts=True)

        osc_alerts = [a for a in alerts if a["pattern_type"] == "score_oscillation"]
        self.assertEqual(len(osc_alerts), 0, "Small delta should not trigger")

    def test_emergency_at_2x_threshold(self):
        state = SentinelState()
        p1 = json.dumps({"peer_scores": [{"node_validator": "rTestValidator1", "score": 1.0}]})
        p2 = json.dumps({"peer_scores": [{"node_validator": "rTestValidator1", "score": -1.5}]})

        tx1 = _make_tx("tx_emerg_1", action_type="health_signature", ledger_index=1000, raw_payload=p1)
        tx2 = _make_tx("tx_emerg_2", action_type="health_signature", ledger_index=1005, raw_payload=p2)

        ingest_transaction(state, tx1, TEST_CONFIG, [], suppress_alerts=True)
        alerts = ingest_transaction(state, tx2, TEST_CONFIG, [], suppress_alerts=True)

        osc_alerts = [a for a in alerts if a["pattern_type"] == "score_oscillation"]
        self.assertTrue(len(osc_alerts) > 0)
        self.assertEqual(osc_alerts[0]["severity"], "emergency")


class TestWebhookDelivery(unittest.TestCase):
    @patch("webhook_notifier.send_webhook")
    def test_webhook_dispatched_on_alert(self, mock_send):
        mock_send.return_value = True
        webhooks = [
            {"name": "test", "url": "https://example.com/hook", "type": "generic", "enabled": True, "min_severity": "info"}
        ]

        state = SentinelState()
        payload = json.dumps({"peer_scores": [{"node_validator": "rTestValidator1", "score": 1.0}]})
        payload2 = json.dumps({"peer_scores": [{"node_validator": "rTestValidator1", "score": -1.5}]})

        tx1 = _make_tx("tx_wh_1", action_type="health_signature", ledger_index=1000, raw_payload=payload)
        tx2 = _make_tx("tx_wh_2", action_type="health_signature", ledger_index=1005, raw_payload=payload2)

        ingest_transaction(state, tx1, TEST_CONFIG, webhooks, suppress_alerts=True)
        ingest_transaction(state, tx2, TEST_CONFIG, webhooks, suppress_alerts=False)

        self.assertTrue(mock_send.called)
        call_args = mock_send.call_args
        sent_payload = call_args[0][1]
        # dispatch_event wraps via format_generic_payload: {service, severity, event}
        self.assertIn("event", sent_payload)
        self.assertIn("event_type", sent_payload["event"])

    @patch("webhook_notifier.send_webhook")
    def test_jail_recommendation_payload_structure(self, mock_send):
        mock_send.return_value = True
        webhooks = [
            {"name": "test", "url": "https://example.com/hook", "type": "generic", "enabled": True, "min_severity": "info"}
        ]

        state = SentinelState()
        same_payload = '{"amendment_id": "test123"}'
        tx1 = _make_tx("tx_jail_1", ledger_index=1000, raw_payload=same_payload)
        tx2 = _make_tx("tx_jail_2", ledger_index=1001, raw_payload=same_payload)

        ingest_transaction(state, tx1, TEST_CONFIG, webhooks, suppress_alerts=True)
        ingest_transaction(state, tx2, TEST_CONFIG, webhooks, suppress_alerts=False)

        self.assertTrue(mock_send.called)
        call_args = mock_send.call_args
        payload = call_args[0][1]

        # dispatch_event wraps via format_generic_payload
        inner = payload["event"]
        self.assertEqual(inner["event_type"], "emergency_jail_recommendation")
        self.assertEqual(inner["pattern_type"], "double_signing")
        self.assertIn("offending_validator_address", inner)
        self.assertIn("severity", inner)
        self.assertIn("evidence_summary", inner)
        self.assertIn("detection_timestamp", inner)
        self.assertEqual(inner["sentinel_version"], "1.0.0")


class TestE2ECombined(unittest.TestCase):
    @patch("webhook_notifier.send_webhook")
    def test_multiple_patterns_detected(self, mock_send):
        mock_send.return_value = True
        webhooks = [
            {"name": "test", "url": "https://example.com/hook", "type": "generic", "enabled": True, "min_severity": "info"}
        ]

        state = SentinelState()
        all_alerts = []

        same = '{"amendment_id": "combined_test"}'
        tx1 = _make_tx("tx_e2e_1", ledger_index=1000, raw_payload=same)
        tx2 = _make_tx("tx_e2e_2", ledger_index=1001, raw_payload=same)
        all_alerts.extend(ingest_transaction(state, tx1, TEST_CONFIG, webhooks, suppress_alerts=True))
        all_alerts.extend(ingest_transaction(state, tx2, TEST_CONFIG, webhooks, suppress_alerts=True))

        for i in range(4):
            tx = _make_tx(f"tx_e2e_rf_{i}", ledger_index=1010 + i * 10,
                          raw_payload=f'{{"rf": {i}}}')
            all_alerts.extend(ingest_transaction(state, tx, TEST_CONFIG, webhooks, suppress_alerts=True))

        p1 = json.dumps({"peer_scores": [{"node_validator": "rTestValidator1", "score": 0.9}]})
        p2 = json.dumps({"peer_scores": [{"node_validator": "rTestValidator1", "score": -0.7}]})
        tx_h1 = _make_tx("tx_e2e_h1", action_type="health_signature", ledger_index=1020, raw_payload=p1)
        tx_h2 = _make_tx("tx_e2e_h2", action_type="health_signature", ledger_index=1025, raw_payload=p2)
        all_alerts.extend(ingest_transaction(state, tx_h1, TEST_CONFIG, webhooks, suppress_alerts=True))
        all_alerts.extend(ingest_transaction(state, tx_h2, TEST_CONFIG, webhooks, suppress_alerts=False))

        pattern_types = set(a["pattern_type"] for a in all_alerts)
        self.assertGreaterEqual(len(pattern_types), 2, f"Expected >= 2 distinct patterns, got {pattern_types}")
        self.assertTrue(mock_send.called, "Webhooks should have been called")


class TestReplayWithDB(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(SCHEMA_SQL)
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def test_replay_detects_patterns_from_db(self):
        now = "2026-04-01T12:00:00+00:00"
        same = '{"amendment_id": "replay_test"}'
        records = [
            ("rpl_1", "rValidator", "amendment_proposal", "gov", same, None, now, 1000),
            ("rpl_2", "rValidator", "amendment_proposal", "gov", same, None, now, 1001),
        ]
        for r in records:
            self.conn.execute(
                "INSERT INTO governance_transactions "
                "(tx_hash, validator_address, action_type, memo_schema, raw_payload, scores_json, timestamp, ledger_index, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (*r, now),
            )
        self.conn.commit()

        rows = self.conn.execute(
            "SELECT * FROM governance_transactions ORDER BY ledger_index ASC"
        ).fetchall()

        state = SentinelState()
        all_alerts = []
        for row in rows:
            tx = dict(row)
            alerts = ingest_transaction(state, tx, TEST_CONFIG, [], suppress_alerts=True)
            all_alerts.extend(alerts)

        double_alerts = [a for a in all_alerts if a["pattern_type"] == "double_signing"]
        self.assertEqual(len(double_alerts), 1, "Replay should detect double_signing from DB data")


if __name__ == "__main__":
    unittest.main()
