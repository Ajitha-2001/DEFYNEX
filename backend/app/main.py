from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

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

app.include_router(alerts.router)
app.include_router(ioc_router.router)
app.include_router(chat_router.router)


@app.get("/api/health")
def health():
    return {"status": "ok"}
