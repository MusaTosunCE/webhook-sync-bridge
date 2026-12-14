"""HMAC-SHA256 webhook verification, payload mapping, idempotency, and retry logic."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Callable
import urllib.error


class SignatureVerificationError(ValueError):
    """Raised when webhook signature or replay timestamp validation fails."""


class RateLimitError(RuntimeError):
    """Raised on upstream HTTP 429 Too Many Requests."""


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize payload deterministically for HMAC verification and idempotency."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_payload(payload: dict[str, Any], timestamp: int, secret: str) -> str:
    """Compute Stripe-style HMAC-SHA256 signature over '<timestamp>.<canonical_json>'."""
    signed_content = f"{timestamp}.{canonical_json(payload)}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()


def verify_signature(
    payload: dict[str, Any],
    *,
    signature: str,
    timestamp: int,
    secret: str,
    now_ts: int | None = None,
    tolerance_seconds: int = 300,
) -> None:
    """Verify HMAC-SHA256 signature with constant-time compare and replay window check."""
    if not signature or not isinstance(signature, str):
        raise SignatureVerificationError("Missing webhook signature.")
    current = int(now_ts if now_ts is not None else time.time())
    if tolerance_seconds > 0 and abs(current - int(timestamp)) > tolerance_seconds:
        raise SignatureVerificationError(
            f"Webhook timestamp {timestamp} outside {tolerance_seconds}s replay tolerance."
        )
    expected = sign_payload(payload, int(timestamp), secret)
    if not hmac.compare_digest(expected, signature.strip().lower()):
        raise SignatureVerificationError("Invalid HMAC-SHA256 webhook signature.")


def map_event_to_target(event: dict[str, Any]) -> dict[str, Any]:
    """Validate incoming webhook event schema and map to normalized ERP target format."""
    for required in ("event_id", "event_type", "payload"):
        if required not in event or not event[required]:
            raise ValueError(f"Missing required event field: {required}")

    payload = event["payload"]
    if not isinstance(payload, dict):
        raise ValueError("Event payload must be a JSON object.")

    for field in ("order_id", "customer_email", "amount_usd", "currency"):
        if field not in payload or payload[field] in (None, ""):
            raise ValueError(f"Missing required payload field: {field}")

    amount = float(payload["amount_usd"])
    if amount < 0:
        raise ValueError("amount_usd cannot be negative.")

    return {
        "external_event_id": str(event["event_id"]),
        "sync_action": f"erp.{str(event['event_type']).replace('.', '_')}",
        "order_ref": str(payload["order_id"]).strip(),
        "customer_email": str(payload["customer_email"]).strip().lower(),
        "amount_usd": f"{amount:.2f}",
        "currency": str(payload["currency"]).strip().upper(),
    }


def execute_with_retry(
    func: Callable[[], Any],
    *,
    max_retries: int = 3,
    backoff_seconds: float = 0.05,
) -> Any:
    """Retry transient HTTP 429 / TimeoutError with Retry-After support."""
    attempt = 0
    while True:
        try:
            return func()
        except urllib.error.HTTPError as exc:
            if exc.code != 429 or attempt >= max_retries:
                raise
            raw_ra = exc.headers.get("Retry-After") if exc.headers else None
            delay = float(raw_ra) if raw_ra else backoff_seconds * (2**attempt)
        except (RateLimitError, TimeoutError):
            if attempt >= max_retries:
                raise
            delay = backoff_seconds * (2**attempt)

        if delay > 0:
            time.sleep(delay)
        attempt += 1


class IdempotencyStore:
    """In-memory SHA-256 idempotency registry preventing duplicate target syncs."""

    def __init__(self) -> None:
        self._seen: dict[str, dict[str, Any]] = {}

    @staticmethod
    def build_key(event_id: str) -> str:
        return hashlib.sha256(event_id.strip().lower().encode("utf-8")).hexdigest()[:24]

    def has(self, key: str) -> bool:
        return key in self._seen

    def get(self, key: str) -> dict[str, Any] | None:
        return self._seen.get(key)

    def record(self, key: str, result: dict[str, Any]) -> None:
        self._seen[key] = result
