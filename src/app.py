"""Webhook Sync Bridge: CLI batch simulator and local HTTP webhook server."""

from __future__ import annotations

import argparse
import http.server
import json
import os
from pathlib import Path
from typing import Any, Callable, Sequence

from .bridge import (
    IdempotencyStore,
    SignatureVerificationError,
    execute_with_retry,
    map_event_to_target,
    sign_payload,
    verify_signature,
)

DEFAULT_DEMO_SECRET = "demo-signing-secret"


def _default_target_sink(mapped: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
    return {
        "status": "synced",
        "idempotency_key": idempotency_key,
        "target_payload": mapped,
    }


def process_webhook_event(
    event: dict[str, Any],
    *,
    secret: str,
    idempotency_store: IdempotencyStore | None = None,
    now_ts: int | None = None,
    tolerance_seconds: int = 300,
    sink: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify signature, map schema, deduplicate, and sync a webhook event."""
    payload = event.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("Webhook event must include a JSON object 'payload'.")

    verify_signature(
        payload,
        signature=str(event.get("signature") or ""),
        timestamp=int(event.get("timestamp") or 0),
        secret=secret,
        now_ts=now_ts,
        tolerance_seconds=tolerance_seconds,
    )

    mapped = map_event_to_target(event)
    idem_key = IdempotencyStore.build_key(mapped["external_event_id"])

    if idempotency_store is not None and idempotency_store.has(idem_key):
        prior = idempotency_store.get(idem_key) or {}
        return {**prior, "status": "skipped_duplicate", "idempotency_key": idem_key}

    fn = sink if sink is not None else _default_target_sink
    max_retries = int(os.getenv("MAX_RETRIES", "3"))
    backoff = float(os.getenv("RETRY_BACKOFF_SECONDS", "0.05"))
    result = execute_with_retry(
        lambda: fn(mapped, idem_key),
        max_retries=max_retries,
        backoff_seconds=backoff,
    )
    if idempotency_store is not None:
        idempotency_store.record(idem_key, result)
    return result


def process_batch(
    events: list[dict[str, Any]],
    *,
    secret: str,
    reference_ts: int | None = None,
) -> dict[str, Any]:
    """Process a batch of webhook events, quarantining invalid signatures/schemas."""
    store = IdempotencyStore()
    synced: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []

    for idx, event in enumerate(events):
        try:
            res = process_webhook_event(
                event,
                secret=secret,
                idempotency_store=store,
                now_ts=reference_ts if reference_ts is not None else int(event.get("timestamp") or 0),
            )
            synced.append(res)
        except (SignatureVerificationError, ValueError, TypeError) as exc:
            quarantined.append(
                {
                    "index": idx,
                    "event_id": event.get("event_id", ""),
                    "error": str(exc),
                }
            )

    return {
        "total_events": len(events),
        "synced_count": sum(1 for r in synced if r["status"] == "synced"),
        "duplicate_count": sum(1 for r in synced if r["status"] == "skipped_duplicate"),
        "quarantined_count": len(quarantined),
        "results": synced,
        "quarantined": quarantined,
    }


def build_demo_events(secret: str = DEFAULT_DEMO_SECRET, base_ts: int = 1765740000) -> list[dict[str, Any]]:
    """Build synthetic webhook events with valid, duplicate, invalid-sig, and malformed cases."""
    valid_payload = {
        "order_id": "ORD-8801",
        "customer_email": "billing@acme-example.com",
        "amount_usd": 499.5,
        "currency": "usd",
    }
    valid_sig = sign_payload(valid_payload, base_ts, secret)
    return [
        {
            "event_id": "evt-9001",
            "event_type": "order.paid",
            "timestamp": base_ts,
            "signature": valid_sig,
            "payload": valid_payload,
        },
        {
            "event_id": "evt-9001",
            "event_type": "order.paid",
            "timestamp": base_ts,
            "signature": valid_sig,
            "payload": valid_payload,
        },
        {
            "event_id": "evt-9002",
            "event_type": "order.paid",
            "timestamp": base_ts,
            "signature": "0" * 64,
            "payload": valid_payload,
        },
        {
            "event_id": "evt-9003",
            "event_type": "order.paid",
            "timestamp": base_ts,
            "signature": sign_payload({"order_id": "ORD-8802"}, base_ts, secret),
            "payload": {"order_id": "ORD-8802"},
        },
    ]


class _WebhookHandler(http.server.BaseHTTPRequestHandler):
    secret = DEFAULT_DEMO_SECRET
    store = IdempotencyStore()

    def _send_json(self, code: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/webhook":
            self._send_json(404, {"error": "Not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            event = json.loads(raw) if raw.strip() else {}
            res = process_webhook_event(event, secret=self.secret, idempotency_store=self.store)
        except SignatureVerificationError as exc:
            self._send_json(401, {"error": str(exc)})
            return
        except (json.JSONDecodeError, ValueError) as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, res)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def create_webhook_server(host: str = "127.0.0.1", port: int = 8020, secret: str | None = None) -> http.server.ThreadingHTTPServer:
    class ConfiguredHandler(_WebhookHandler):
        pass

    ConfiguredHandler.secret = secret or os.getenv("WEBHOOK_SIGNING_SECRET", DEFAULT_DEMO_SECRET)
    ConfiguredHandler.store = IdempotencyStore()
    return http.server.ThreadingHTTPServer((host, port), ConfiguredHandler)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify, map, and deduplicate B2B webhook events.")
    parser.add_argument("--input", help="Path to JSON webhook events list.")
    parser.add_argument("--serve", action="store_true", help="Start local HTTP webhook server.")
    parser.add_argument("--port", type=int, default=8020)
    args = parser.parse_args(argv)

    secret = os.getenv("WEBHOOK_SIGNING_SECRET", DEFAULT_DEMO_SECRET)
    if args.serve:
        server = create_webhook_server(port=args.port, secret=secret)
        print(f"Webhook Sync Bridge listening on http://127.0.0.1:{args.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.server_close()
        return 0

    default_path = Path(__file__).resolve().parent.parent / "dummy_data" / "sample_events.json"
    input_path = Path(args.input) if args.input else default_path
    events = json.loads(input_path.read_text(encoding="utf-8"))
    summary = process_batch(events, secret=secret)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
