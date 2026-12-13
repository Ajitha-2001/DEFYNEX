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


def _parse_users(raw: str) -> dict:
    """Extra member accounts from DEFYNEX_USERS.

    Format (one Railway variable, entries separated by ";"):
        username:scrypt:N:r:p:salt:dk;username2:scrypt:N:r:p:salt:dk
    The hash itself contains ":" so split only on the FIRST colon.
    Usernames are 3-40 chars, letters/digits/_/- only. Bad entries are ignored.
    """
    users = {}
    for entry in (raw or "").split(";"):
        entry = entry.strip()
        if not entry or ":" not in entry:
            continue
        name, _, pw_hash = entry.partition(":")
        name = name.strip().lower()
        pw_hash = pw_hash.strip()
        if not (3 <= len(name) <= 40) or not all(c.isalnum() or c in "_-" for c in name):
            continue
        if name == ADMIN_USERNAME.lower() or not pw_hash.startswith("scrypt:"):
            continue
        users[name] = pw_hash
    return users


# Extra member accounts. Same access as the admin (upload, AI, IOC, status
# changes). Self-registered members are chat-only (see ALLOW_REGISTER).
EXTRA_USERS = _parse_users(os.getenv("DEFYNEX_USERS", ""))
# When false (default) every data endpoint needs a signed-in analyst.
# When true, alerts can be *read* anonymously; anything that writes data or
# spends AI / threat-intel quota still requires sign-in.
PUBLIC_READ = _bool("DEFYNEX_PUBLIC_READ", False)
# Public sign-up (email + verification code, or Google). Self-registered
# members get the AI assistant ONLY: uploads, investigations, reports and IOC
# lookups stay with the admin / DEFYNEX_USERS analysts. Set false to close it.
ALLOW_REGISTER = _bool("DEFYNEX_ALLOW_REGISTER", True)
SESSION_HOURS = _int("DEFYNEX_SESSION_HOURS", 8)
# Must be true behind HTTPS (production). Set false only for http://localhost.
COOKIE_SECURE = _bool("DEFYNEX_COOKIE_SECURE", IS_PRODUCTION)
COOKIE_NAME = "__Host-dfx_session" if COOKIE_SECURE else "dfx_session"

# --- CORS / origins -------------------------------------------------------
_default_origins = "https://defynexai.cv,https://www.defynexai.cv"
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

# --- Email verification + Google sign-in ---------------------------------
RESEND_API_KEY = os.getenv("RESEND_API_KEY", "")
MAIL_FROM = os.getenv("DEFYNEX_MAIL_FROM", "")          # e.g. "Defynex <no-reply@defynexai.cv>"
CODE_TTL_MINUTES = _int("DEFYNEX_CODE_TTL_MINUTES", 10)
CODE_MAX_ATTEMPTS = _int("DEFYNEX_CODE_MAX_ATTEMPTS", 5)


def _domains(name: str) -> frozenset:
    return frozenset(d.strip().lower() for d in os.getenv(name, "").split(",") if d.strip())


BLOCKED_EMAIL_DOMAINS = _domains("DEFYNEX_BLOCKED_EMAIL_DOMAINS")
ALLOWED_EMAIL_DOMAINS = _domains("DEFYNEX_ALLOWED_EMAIL_DOMAINS")   # empty = any non-disposable domain

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
# Must match the "Authorized redirect URI" in Google Cloud, e.g.
# https://api.defynexai.cv/api/auth/google/callback
GOOGLE_REDIRECT_URI = os.getenv("GOOGLE_REDIRECT_URI", "")
GOOGLE_ENABLED = bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI)
# Where the browser lands after Google sign-in.
FRONTEND_URL = os.getenv("DEFYNEX_FRONTEND_URL", "https://defynexai.cv")

# --- Rate limits ----------------------------------------------------------
AI_LIMIT_PER_HOUR = _int("DEFYNEX_AI_RATE_LIMIT_PER_HOUR", 60)
# Hard daily caps so a prepaid AI balance cannot be drained.
AI_DAILY_LIMIT_PER_USER = _int("DEFYNEX_AI_DAILY_LIMIT_PER_USER", 30)    # AI requests per account per day
AI_DAILY_LIMIT_GLOBAL = _int("DEFYNEX_AI_DAILY_LIMIT_GLOBAL", 500)       # AI requests for the whole site per day
INGEST_LIMIT_PER_HOUR = _int("DEFYNEX_INGEST_RATE_LIMIT_PER_HOUR", 30)
IOC_LIMIT_PER_HOUR = _int("DEFYNEX_IOC_RATE_LIMIT_PER_HOUR", 120)
LOGIN_LIMIT_PER_15_MIN = _int("DEFYNEX_LOGIN_RATE_LIMIT", 8)
ANON_INGEST_LIMIT_PER_HOUR = _int("DEFYNEX_ANON_INGEST_RATE_LIMIT", 10)   # log uploads per IP per hour, no login
ANON_IOC_LIMIT_PER_HOUR = _int("DEFYNEX_ANON_IOC_RATE_LIMIT", 30)         # IOC lookups per IP per hour, no login
REGISTER_LIMIT_PER_HOUR = _int("DEFYNEX_REGISTER_RATE_LIMIT", 10)   # verification emails per IP per hour

# --- Input limits ---------------------------------------------------------
MAX_CHAT_CHARS = _int("DEFYNEX_MAX_CHAT_CHARS", 2000)
MAX_IOC_CHARS = _int("DEFYNEX_MAX_IOC_CHARS", 2048)
MAX_UPLOAD_BYTES = _int("DEFYNEX_MAX_UPLOAD_BYTES", 2 * 1024 * 1024)
MAX_UPLOAD_EVENTS = _int("DEFYNEX_MAX_UPLOAD_EVENTS", 2000)

MAX_TOOL_CHARS = _int("DEFYNEX_MAX_TOOL_CHARS", 200_000)     # email / command analyzer input
MAX_PHISH_CHARS = _int("DEFYNEX_MAX_PHISH_CHARS", 8000)      # AI phishing explainer input
TOOL_LIMIT_PER_HOUR = _int("DEFYNEX_TOOL_RATE_LIMIT", 200)           # signed-in, per hour
ANON_TOOL_LIMIT_PER_HOUR = _int("DEFYNEX_ANON_TOOL_RATE_LIMIT", 60)  # no login, per IP per hour

# --- API docs -------------------------------------------------------------
ENABLE_DOCS = _bool("DEFYNEX_ENABLE_DOCS", not IS_PRODUCTION)
