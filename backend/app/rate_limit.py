"""In-memory sliding-window rate limiting, keyed by client IP.

Security fix: the previous version trusted the *first* X-Forwarded-For hop,
which the client fully controls — sending a random XFF value on each
request bypassed every limit. Now X-Forwarded-For is ignored unless
DEFYNEX_TRUSTED_PROXY_HOPS says how many proxies sit in front of the API,
and then the address appended by the outermost trusted proxy is used.

Memory is bounded: stale keys are swept periodically and the table is
capped, so a flood of spoofed source addresses cannot exhaust RAM.

Counters live in one process. Run a single worker, or move this to Redis
if you scale out horizontally.
"""

import threading
import time
from collections import deque

from fastapi import Depends, HTTPException, Request

from . import config
from .auth import require_user

_calls: dict[str, deque] = {}
_lock = threading.Lock()
_MAX_KEYS = 50_000
_last_sweep = 0.0


def client_ip(request: Request) -> str:
    hops = config.TRUSTED_PROXY_HOPS
    if hops > 0:
        forwarded = request.headers.get("x-forwarded-for", "")
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops][:64]
    if request.client:
        return request.client.host
    return "unknown"


def _sweep(now: float, window: int) -> None:
    global _last_sweep
    if now - _last_sweep < 60 and len(_calls) < _MAX_KEYS:
        return
    _last_sweep = now
    for key in [k for k, v in _calls.items() if not v or v[-1] <= now - window]:
        _calls.pop(key, None)
    if len(_calls) >= _MAX_KEYS:  # still too many: drop the oldest half
        for key in sorted(_calls, key=lambda k: _calls[k][-1])[: _MAX_KEYS // 2]:
            _calls.pop(key, None)


def check(key: str, limit: int, window: int = 3600) -> None:
    now = time.time()
    with _lock:
        _sweep(now, 86400)
        history = _calls.setdefault(key, deque())
        while history and history[0] <= now - window:
            history.popleft()
        if len(history) >= limit:
            retry_after = int(window - (now - history[0])) + 1
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Please wait a moment and try again.",
                headers={"Retry-After": str(retry_after)},
            )
        history.append(now)


def _per_user(bucket: str, request: Request, limit: int) -> None:
    """Limit by IP *and* by signed-in user, so rotating IPs or sharing one
    IP between many accounts cannot dodge or exhaust the budget. Ordering
    matters: the signed-in user is resolved by the route's own dependency
    first (FastAPI caches it), see auth.require_user."""
    check(f"{bucket}:{client_ip(request)}", limit)
    user = getattr(request.state, "username", None)
    if user:
        check(f"{bucket}:user:{user}", limit)


def limit_ai(request: Request, sess=Depends(require_user)) -> None:
    request.state.username = sess.username.lower()
    _per_user("ai", request, config.AI_LIMIT_PER_HOUR)


def limit_ingest(request: Request, sess=Depends(require_user)) -> None:
    request.state.username = sess.username.lower()
    _per_user("ingest", request, config.INGEST_LIMIT_PER_HOUR)


def limit_ioc(request: Request, sess=Depends(require_user)) -> None:
    request.state.username = sess.username.lower()
    _per_user("ioc", request, config.IOC_LIMIT_PER_HOUR)


def limit_login(request: Request) -> None:
    check(f"login:{client_ip(request)}", config.LOGIN_LIMIT_PER_15_MIN, window=900)


def limit_register(request: Request) -> None:
    """Sign-ups are much scarcer than logins: a few per IP per day."""
    check(f"register:{client_ip(request)}", config.REGISTER_LIMIT_PER_DAY, window=86400)
