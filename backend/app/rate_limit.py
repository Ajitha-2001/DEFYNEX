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
from .auth import ai_actor, write_actor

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


def check(key: str, limit: int, window: int = 3600, detail: str = "Too many requests. Please wait a moment and try again.") -> None:
    now = time.time()
    with _lock:
        _sweep(now, 86400)   # longest window in use (daily AI caps)
        history = _calls.setdefault(key, deque())
        while history and history[0] <= now - window:
            history.popleft()
        if len(history) >= limit:
            retry_after = int(window - (now - history[0])) + 1
            raise HTTPException(
                status_code=429,
                detail=detail,
                headers={"Retry-After": str(retry_after)},
            )
        history.append(now)


def _limited(bucket: str, request: Request, actor, user_limit: int, anon_limit: int) -> None:
    """Per IP always, plus per account when signed in. Anonymous visitors get
    a smaller budget than accounts."""
    check(f"{bucket}:{client_ip(request)}", user_limit if actor.signed_in else anon_limit)
    if actor.signed_in:
        check(f"{bucket}:user:{actor.owner}", user_limit)


_DAILY_MSG = "Daily AI limit reached. Please try again tomorrow."


def _daily_ai(actor) -> None:
    """Hard daily caps that protect a prepaid AI balance: one per account and
    one for the whole site. Only consulted when a real AI call is about to be made."""
    check(f"aid:user:{actor.owner}", config.AI_DAILY_LIMIT_PER_USER, window=86400, detail=_DAILY_MSG)
    check("aid:global", config.AI_DAILY_LIMIT_GLOBAL, window=86400, detail=_DAILY_MSG)


def limit_ai_for(actor) -> None:
    """AI quota check for code paths that are not behind limit_ai."""
    check(f"ai:user:{actor.owner}", config.AI_LIMIT_PER_HOUR)
    _daily_ai(actor)


def limit_ai(request: Request, actor=Depends(ai_actor)) -> None:
    _limited("ai", request, actor, config.AI_LIMIT_PER_HOUR, config.AI_LIMIT_PER_HOUR)
    _daily_ai(actor)


def limit_ingest(request: Request, actor=Depends(write_actor)) -> None:
    _limited("ingest", request, actor, config.INGEST_LIMIT_PER_HOUR, config.ANON_INGEST_LIMIT_PER_HOUR)


def limit_ioc(request: Request, actor=Depends(write_actor)) -> None:
    _limited("ioc", request, actor, config.IOC_LIMIT_PER_HOUR, config.ANON_IOC_LIMIT_PER_HOUR)


def limit_tools(request: Request, actor=Depends(write_actor)) -> None:
    _limited("tool", request, actor, config.TOOL_LIMIT_PER_HOUR, config.ANON_TOOL_LIMIT_PER_HOUR)


def limit_general(request: Request, actor=Depends(write_actor)) -> None:
    _limited("gen", request, actor, 600, 300)


def limit_login(request: Request) -> None:
    check(f"login:{client_ip(request)}", config.LOGIN_LIMIT_PER_15_MIN, window=900)


def limit_register(request: Request) -> None:
    """Verification emails per IP (stops mail-bombing via the sign-up form)."""
    check(f"register:{client_ip(request)}", config.REGISTER_LIMIT_PER_HOUR)
