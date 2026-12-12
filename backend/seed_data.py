"""
Optional: load the bundled sample incident (phishing -> encoded PowerShell
-> credential dumping) into a local database, e.g. to try the workflow on a
development machine. It is never loaded automatically.

Usage:
    cd backend
    python seed_data.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from app.database import SessionLocal, engine, Base, migrate
from app import models, log_parser  # noqa: F401  (models registers tables)

Base.metadata.create_all(bind=engine)
migrate()

SAMPLE_LOG = os.path.join(os.path.dirname(__file__), "sample_logs", "incident_powershell_credtheft.jsonl")

if __name__ == "__main__":
    db = SessionLocal()
    raw_events = log_parser.load_jsonl(SAMPLE_LOG)
    created = log_parser.ingest_and_detect(db, raw_events)
    print(f"Seeded {len(raw_events)} raw events -> {len(created)} alert(s):")
    for a in created:
        print(f"  [{a.severity:8s}] #{a.id} {a.title}")
    db.close()
