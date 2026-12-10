"""
Run this once to load the included sample dataset for evaluation.
It loads one sample incident (PowerShell -> credential dumping) so the
dashboard, investigation, and report features can be reviewed without
production log data. It is not loaded automatically.

Usage:
    cd backend
    python seed_data.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from app.database import SessionLocal, engine, Base
from app import log_parser

Base.metadata.create_all(bind=engine)

SAMPLE_LOG = os.path.join(os.path.dirname(__file__), "sample_logs", "incident_powershell_credtheft.jsonl")

if __name__ == "__main__":
    db = SessionLocal()
    raw_events = log_parser.load_jsonl(SAMPLE_LOG)
    created = log_parser.ingest_and_detect(db, raw_events)
    print(f"Seeded {len(raw_events)} raw events -> {len(created)} alert(s):")
    for a in created:
        print(f"  [{a.severity:8s}] #{a.id} {a.title}")
    db.close()
