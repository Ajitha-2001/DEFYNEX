from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import models
from .database import engine
from .routers import alerts, ioc_router, chat_router

models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="SentinelAI — AI Security Copilot API",
    description="Backend for the SentinelAI incident investigation, IOC analysis, and reporting platform.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten this to your frontend origin in production
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(alerts.router)
app.include_router(ioc_router.router)
app.include_router(chat_router.router)


@app.get("/api/health")
def health():
    return {"status": "ok"}
