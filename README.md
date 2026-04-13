# PostFiat Governance History Indexer

An XRPL governance event scanner, adversarial behavior detector, and webhook notifier for the PostFiat network. Indexes on-chain governance memo transactions into a local SQLite database and exposes them through a REST API with real-time alerting.

## Architecture

```
XRPL Ledger
    │
    ├── scanner.py ────── account-based polling
    ├── scanner.py ────── ledger-wide scanning
    │         │
    │         ▼
    │    db.py (SQLite)
    │         │
    ├── api.py ─────────── FastAPI REST + dashboard
    ├── sentinel.py ────── adversarial detection engine
    └── webhook_notifier.py ── Discord / Slack / generic alerts
```

## Components

### Scanner (`scanner.py`)

Two scanning modes that decode XRPL memo transactions and classify them into governance schemas:

| Schema | Action Type |
|---|---|
| `postfiat.unl_vote.v1` | `unl_vote` |
| `postfiat.validator_health_signature.v1` | `health_signature` |
| `postfiat.unl_amendment.v1` | `amendment_proposal` |
| `postfiat.unl_amendment_receipt.v1` | `amendment_receipt` |

- **Account scanner** — polls specific validator accounts on a configurable interval
- **Ledger scanner** — monitors all ledgers sequentially, auto-backfills gaps on restart
- Handles both plaintext and zlib-compressed memo payloads
- Supports xrpl-py v3 and v4 response formats

### REST API (`api.py`)

FastAPI server with endpoints:

| Endpoint | Description |
|---|---|
| `GET /governance` | Paginated, filterable transaction list |
| `GET /governance/stats` | Summary counts by action type |
| `GET /governance/{tx_hash}` | Single transaction detail |
| `GET /validators` | Proxied validator list from VHS |
| `GET /dashboard` | Built-in governance dashboard UI |

Query parameters for `/governance`: `validator`, `action_type`, `from_ts`, `to_ts`, `page`, `page_size`.

### Sentinel (`sentinel.py`)

Adversarial validator behavior detection engine with three detection patterns:

| Pattern | Detects | Severity |
|---|---|---|
| **Double signing** | Identical amendment proposals within a ledger window | warning → critical at 3+ |
| **Rapid-fire proposals** | Too many proposals within a sliding ledger window | warning → critical at 2x threshold |
| **Score oscillation** | Anomalous score swings between health signatures | warning → critical → emergency |

Runs in two modes:
- **Realtime** — warms up from recent history then polls for new ledgers
- **Replay** — scans a ledger range and reports all detected alerts with a summary

Emits Emergency Jail Recommendations through the webhook pipeline when adversarial behavior is detected.

### Webhook Notifier (`webhook_notifier.py`)

Polls the REST API for new governance events and dispatches formatted alerts:

- **Discord** — rich embeds with color-coded severity
- **Slack** — Block Kit formatted messages with severity emoji
- **Generic** — JSON payload to any HTTP endpoint

Events are classified by severity (`info`, `high`, `critical`) based on action type and quorum thresholds. Each webhook has a configurable minimum severity filter.

### Backtest (`backtest.py`)

Replay engine that simulates different governance parameter configurations against historical data. Compares three profiles out of the box:

| Parameter | Conservative | Current | Aggressive |
|---|---|---|---|
| Jail trigger score | -0.5 | -0.4 | -0.3 |
| Warning window | 3 | 2 | 1 |
| Supermajority % | 90% | 80% | 70% |
| Recovery window | 50 ledgers | 30 ledgers | 15 ledgers |

Outputs a side-by-side ASCII comparison table showing jails, false positives, amendment outcomes, and network churn under each configuration.

## Setup

### Install dependencies

```bash
pip install -r requirements.txt
```

### Configure

```bash
cp config.json.example config.json
cp webhook_config.yaml.example webhook_config.yaml
```

Edit `config.json` with your XRPL RPC URL and accounts to monitor. Edit `webhook_config.yaml` with your webhook endpoints.

### Run

All commands go through `main.py`:

```bash
# Start the REST API
python main.py api

# Start continuous account-based scanning
python main.py scanner

# Start continuous ledger-wide scanning
python main.py ledger-scanner

# One-shot historical backfill (account-based)
python main.py backfill
python main.py backfill --accounts rAccount1 rAccount2

# One-shot historical backfill (ledger-wide)
python main.py ledger-backfill --start 90000000

# Start webhook notifier
python main.py webhooks --webhook-config webhook_config.yaml

# Run parameter backtest
python main.py backtest
python main.py backtest --bt-config custom_config.json

# Start sentinel (realtime monitoring)
python main.py sentinel --mode realtime --sentinel-config sentinel_config.yaml

# Run sentinel in replay mode over a ledger range
python main.py sentinel --mode replay --start-ledger 90000000 --end-ledger 90001000
```

### Run tests

```bash
python test_sentinel.py
```

## Database

SQLite with WAL mode. Schema:

```sql
CREATE TABLE governance_transactions (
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
```

Indexed on `validator_address`, `action_type`, `timestamp`, and `ledger_index`.

## Dependencies

- `xrpl-py` >= 4.5.0 — XRPL client
- `fastapi` >= 0.115.0 — REST API
- `uvicorn` >= 0.32.0 — ASGI server
- `requests` >= 2.31.0 — webhook delivery
- `PyYAML` >= 6.0 — config parsing

## License

MIT
