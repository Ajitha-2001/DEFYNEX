import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from . import ai_assistant, config, models
from .database import engine, migrate
from .routers import admin_router, alerts, auth_router, chat_router, ioc_router, tools_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("defynex")

models.Base.metadata.create_all(bind=engine)
migrate()

if not config.ADMIN_PASSWORD_HASH:
    log.warning(
        "DEFYNEX_ADMIN_PASSWORD_HASH is not set — nobody can sign in. "
        "Run `python -m app.auth hash-password` and set it on the host."
    )
if config.IS_PRODUCTION and not config.COOKIE_SECURE:
    log.warning("DEFYNEX_COOKIE_SECURE is off in production — session cookies may travel over HTTP.")

app = FastAPI(
    title="Defynex API",
    description="Incident investigation, IOC analysis and reporting.",
    version="2.0.0",
    docs_url="/docs" if config.ENABLE_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if config.ENABLE_DOCS else None,
)

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class SecurityMiddleware(BaseHTTPMiddleware):
    """Origin check for state-changing requests + hardened response headers."""

    async def dispatch(self, request: Request, call_next):
        if request.method in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            # Browsers always send Origin on cross-origin POST/PATCH. A request
            # from a non-allowed site is refused before any handler runs.
            if origin and origin not in config.ALLOWED_ORIGINS:
                return JSONResponse({"detail": "Origin not allowed."}, status_code=403)
            length = request.headers.get("content-length")
            if length and length.isdigit() and int(length) > config.MAX_UPLOAD_BYTES + 64 * 1024:
                return JSONResponse({"detail": "Request body too large."}, status_code=413)

        response = await call_next(request)
        h = response.headers
        h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-site"
        if not request.url.path.startswith("/docs"):
            h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        h["Cache-Control"] = "no-store"
        if "server" in h:
            del h["server"]
        return response


app.add_middleware(SecurityMiddleware)
# CORS is added last so it runs first (outermost) and answers preflights.
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token", "X-Defynex"],
    max_age=600,
)


@app.exception_handler(RequestValidationError)
async def validation_handler(_request: Request, exc: RequestValidationError):
    # Return field + message only — never echo the submitted input back.
    errors = [
        {"field": ".".join(str(p) for p in e.get("loc", [])[1:]), "message": e.get("msg", "invalid")}
        for e in exc.errors()
    ]
    return JSONResponse({"detail": "Invalid request.", "errors": errors}, status_code=422)


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception):
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error."}, status_code=500)


app.include_router(auth_router.router)
app.include_router(alerts.router)
app.include_router(ioc_router.router)
app.include_router(chat_router.router)
app.include_router(tools_router.router)
app.include_router(admin_router.router)


@app.get("/api/health")
def health():
    # Which AI is active (never the key or URL), so a deploy can be verified.
    key, _url, model, custom = ai_assistant._provider()
    return {"status": "ok", "ai": {"enabled": bool(key), "model": model if key else None,
                                    "provider": ("custom" if custom else "built-in") if key else None}}
