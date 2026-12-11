"""Simple in-memory per-IP rate limiting for Defynex.

No new dependencies: a sliding-window counter kept in memory, keyed by
client IP (X-Forwarded-For first hop when behind Railway's proxy).

Applied only to endpoints that cost money or write data:
- AI endpoints (chat, investigate, report) share one budget, because they
  all call Coarena / Groq and draw on the same $5/day free allowance.
- Log ingestion is limited separately, because it writes alerts to the DB.

Limits are generous for a portfolio demo (20 AI calls per IP per hour)
but stop one visitor spamming the chat and burning the daily allowance.
The limit can be raised with DEFYNEX_AI_RATE_LIMIT_PER_HOUR.
Counters reset when the backend restarts; that is fine for this purpose.
"""

import os
import time
from collections import deque

from fastapi import HTTPException, Request

AI_LIMIT_PER_HOUR = int(os.getenv("DEFYNEX_AI_RATE_LIMIT_PER_HOUR", "20"))
INGEST_LIMIT_PER_HOUR = int(os.getenv("DEFYNEX_INGEST_RATE_LIMIT_PER_HOUR", "10"))
WINDOW_SECONDS = 3600

# key -> deque of request timestamps (seconds since epoch)
_calls: dict[str, deque] = {}


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client:
        return request.client.host
    return "unknown"


def _check(key: str, limit: int) -> None:
    now = time.time()
    history = _calls.setdefault(key, deque())
    while history and history[0] <= now - WINDOW_SECONDS:
        history.popleft()
    if len(history) >= limit:
        retry_after = int(WINDOW_SECONDS - (now - history[0])) + 1
        raise HTTPException(
            status_code=429,
            detail=(
                f"Rate limit reached ({limit} requests per hour). "
                "Please wait a little while and try again."
            ),
            headers={"Retry-After": str(retry_after)},
        )
    history.append(now)


def limit_ai(request: Request) -> None:
    """Shared budget for every endpoint that calls the AI model."""
    _check(f"ai:{_client_ip(request)}", AI_LIMIT_PER_HOUR)


def limit_ingest(request: Request) -> None:
    """Budget for log-file uploads, which create alerts in the database."""
    _check(f"ingest:{_client_ip(request)}", INGEST_LIMIT_PER_HOUR)
