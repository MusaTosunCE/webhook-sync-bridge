"""Unit tests for webhook-sync-bridge."""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request

from src.app import DEFAULT_DEMO_SECRET, create_webhook_server, process_batch, process_webhook_event
from src.bridge import IdempotencyStore, SignatureVerificationError, execute_with_retry, sign_payload

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_EVENTS_PATH = PROJECT_ROOT / "dummy_data" / "sample_events.json"


class TestWebhookSyncBridge(unittest.TestCase):
    def test_sample_events_batch_sync_dedup_and_quarantine(self) -> None:
        events = json.loads(SAMPLE_EVENTS_PATH.read_text(encoding="utf-8"))
        summary = process_batch(events, secret=DEFAULT_DEMO_SECRET)

        self.assertEqual(summary["total_events"], 4)
        self.assertEqual(summary["synced_count"], 1)
        self.assertEqual(summary["duplicate_count"], 1)
        self.assertEqual(summary["quarantined_count"], 2)
        self.assertEqual(summary["results"][0]["target_payload"]["order_ref"], "ORD-8801")
        self.assertEqual(summary["results"][0]["target_payload"]["currency"], "USD")

    def test_replay_timestamp_expired_rejected(self) -> None:
        payload = {
            "order_id": "ORD-99",
            "customer_email": "ops@example.com",
            "amount_usd": 100,
            "currency": "USD",
        }
        old_ts = 1700000000
        event = {
            "event_id": "evt-old",
            "event_type": "order.paid",
            "timestamp": old_ts,
            "signature": sign_payload(payload, old_ts, DEFAULT_DEMO_SECRET),
            "payload": payload,
        }
        with self.assertRaises(SignatureVerificationError):
            process_webhook_event(event, secret=DEFAULT_DEMO_SECRET, now_ts=old_ts + 600, tolerance_seconds=300)

    def test_http_429_retries_then_succeeds(self) -> None:
        attempts = {"n": 0}

        def flaky() -> str:
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise urllib.error.HTTPError(
                    url="https://api.example.com/erp",
                    code=429,
                    msg="Too Many Requests",
                    hdrs={"Retry-After": "0.001"},
                    fp=io.BytesIO(b""),
                )
            return "synced"

        self.assertEqual(execute_with_retry(flaky, max_retries=3, backoff_seconds=0.001), "synced")
        self.assertEqual(attempts["n"], 3)

    def test_live_http_server_valid_and_invalid_signature(self) -> None:
        server = create_webhook_server(port=0, secret=DEFAULT_DEMO_SECRET)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            events = json.loads(SAMPLE_EVENTS_PATH.read_text(encoding="utf-8"))
            req_ok = urllib.request.Request(
                url=f"http://127.0.0.1:{port}/webhook",
                data=json.dumps(events[0]).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            # Send with tolerance ignored by using current timestamp for live server
            import time
            ts = int(time.time())
            live_event = {
                **events[0],
                "timestamp": ts,
                "signature": sign_payload(events[0]["payload"], ts, DEFAULT_DEMO_SECRET),
            }
            req_ok.data = json.dumps(live_event).encode("utf-8")
            with urllib.request.urlopen(req_ok, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["status"], "synced")

            bad_req = urllib.request.Request(
                url=f"http://127.0.0.1:{port}/webhook",
                data=json.dumps({**live_event, "signature": "bad"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_cli_outputs_json_summary(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "src.app"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["synced_count"], 1)
        self.assertEqual(data["quarantined_count"], 2)


if __name__ == "__main__":
    unittest.main()
