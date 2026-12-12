"""Central configuration. Every value comes from the environment so no
secret ever lives in the repository or the frontend bundle."""

import os


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


ENVIRONMENT = os.getenv("DEFYNEX_ENV", "production").lower()
IS_PRODUCTION = ENVIRONMENT == "production"

# --- Access control -------------------------------------------------------
ADMIN_USERNAME = os.getenv("DEFYNEX_ADMIN_USERNAME", "admin")
# scrypt hash produced by:  python -m app.auth hash-password
ADMIN_PASSWORD_HASH = os.getenv("DEFYNEX_ADMIN_PASSWORD_HASH", "")
# When false (default) every data endpoint needs a signed-in analyst.
# When true, alerts can be *read* anonymously; anything that writes data or
# spends AI / threat-intel quota still requires sign-in.
PUBLIC_READ = _bool("DEFYNEX_PUBLIC_READ", False)
SESSION_HOURS = _int("DEFYNEX_SESSION_HOURS", 8)
# Must be true behind HTTPS (production). Set false only for http://localhost.
COOKIE_SECURE = _bool("DEFYNEX_COOKIE_SECURE", IS_PRODUCTION)
COOKIE_NAME = "__Host-dfx_session" if COOKIE_SECURE else "dfx_session"

# --- CORS / origins -------------------------------------------------------
_default_origins = (
    "https://defynexai.cv,https://www.defynexai.cv,"
    "https://ajitha0x.cv,https://www.ajitha0x.cv"
)
if not IS_PRODUCTION:
    _default_origins += ",http://localhost:3000,http://127.0.0.1:3000"
ALLOWED_ORIGINS = [
    o.strip() for o in os.getenv("DEFYNEX_ALLOWED_ORIGINS", _default_origins).split(",") if o.strip()
]

# --- Proxy awareness (for correct per-IP rate limiting) ------------------
# Number of trusted reverse proxies in front of the API (Railway/Render = 1).
# 0 means "ignore X-Forwarded-For entirely" — the safe default, because a
# client can put anything it likes in that header.
TRUSTED_PROXY_HOPS = _int("DEFYNEX_TRUSTED_PROXY_HOPS", 0)

# --- Rate limits ----------------------------------------------------------
AI_LIMIT_PER_HOUR = _int("DEFYNEX_AI_RATE_LIMIT_PER_HOUR", 60)
INGEST_LIMIT_PER_HOUR = _int("DEFYNEX_INGEST_RATE_LIMIT_PER_HOUR", 30)
IOC_LIMIT_PER_HOUR = _int("DEFYNEX_IOC_RATE_LIMIT_PER_HOUR", 120)
LOGIN_LIMIT_PER_15_MIN = _int("DEFYNEX_LOGIN_RATE_LIMIT", 8)

# --- Input limits ---------------------------------------------------------
MAX_CHAT_CHARS = _int("DEFYNEX_MAX_CHAT_CHARS", 2000)
MAX_IOC_CHARS = _int("DEFYNEX_MAX_IOC_CHARS", 2048)
MAX_UPLOAD_BYTES = _int("DEFYNEX_MAX_UPLOAD_BYTES", 2 * 1024 * 1024)
MAX_UPLOAD_EVENTS = _int("DEFYNEX_MAX_UPLOAD_EVENTS", 2000)

# --- API docs -------------------------------------------------------------
ENABLE_DOCS = _bool("DEFYNEX_ENABLE_DOCS", not IS_PRODUCTION)
