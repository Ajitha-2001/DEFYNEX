from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from . import models
from .database import engine
from .routers import alerts, ioc_router, chat_router

models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Defynex — AI Security Analyst API",
    description="Backend for the Defynex incident investigation, IOC analysis, and reporting platform.",
    version="0.1.0",
)

ALLOWED_ORIGINS = [
    "https://defynexai.cv",
    "https://www.defynexai.cv",
    "https://ajitha0x.cv",
    "https://www.ajitha0x.cv",
    "http://localhost:3000",   # local development
    "http://127.0.0.1:3000",   # local development
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Security headers on every API response (JSON-only API, so no CSP
    is set here — a CSP on JSON responses adds nothing and risks breaking
    clients that parse the body. The frontend CSP lives in frontend/_headers
    on Netlify, where it is actually enforced by browsers."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=()"
        )
        # Do not advertise the server / framework version.
        if "server" in response.headers:
            del response.headers["server"]
        return response


app.add_middleware(SecurityHeadersMiddleware)

app.include_router(alerts.router)
app.include_router(ioc_router.router)
app.include_router(chat_router.router)


@app.get("/api/health")
def health():
    return {"status": "ok"}
