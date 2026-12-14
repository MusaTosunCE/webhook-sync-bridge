# webhook-sync-bridge

HMAC-SHA256 Signed B2B Webhook Verification, Schema Mapping & Idempotent Sync Service (`python`).

## What Problem It Solves
Unverified webhooks expose ERPs to spoofed payloads, replay attacks, and duplicate order postings when upstream providers retry. This service verifies `HMAC-SHA256` signatures in constant time (`hmac.compare_digest`), enforces replay timestamp windows, deduplicates events by SHA-256 `event_id`, retries transient `429`/timeout sync errors, quarantines malformed events, and exposes both a batch CLI and a lightweight HTTP endpoint (`POST /webhook`).

## Architecture

```text
  [ Incoming Webhook JSON ]
             │
             ▼
  [ HMAC-SHA256 + Replay Window Check ] ──(invalid)──► [ 401 / Quarantine ]
             │
             ▼
  [ Schema Validation & Field Mapping ] ──(missing)──► [ 400 / Quarantine ]
             │
             ▼
  [ IdempotencyStore + 429/Timeout Retry ] ──► [ Synced ERP Payload ]
```

## Setup & Usage

```powershell
Copy-Item .env.example .env
py -m unittest discover -s tests -v
py -m src.app
```

Optional local HTTP server (`GET /health`, `POST /webhook`):
```powershell
py -m src.app --serve --port 8020
```

## Sample Input & Output
`dummy_data/sample_events.json` contains 4 synthetic events (1 valid paid order, 1 duplicate `evt-9001`, 1 invalid signature `evt-9002`, 1 incomplete payload `evt-9003`).

```json
{
  "total_events": 4,
  "synced_count": 1,
  "duplicate_count": 1,
  "quarantined_count": 2
}
```

## Security Notes
- Zero hardcoded production secrets; uses `WEBHOOK_SIGNING_SECRET` environment configuration.
- All sample payloads use RFC 2606 `@example.com` emails.
