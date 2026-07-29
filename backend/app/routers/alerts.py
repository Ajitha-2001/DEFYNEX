import json
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from sqlalchemy.orm import Session

from .. import models, schemas, mitre, ai_assistant, log_parser
from ..database import get_db

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("", response_model=List[schemas.AlertOut])
def list_alerts(severity: Optional[str] = None, status: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(models.Alert)
    if severity:
        q = q.filter(models.Alert.severity == severity)
    if status:
        q = q.filter(models.Alert.status == status)
    return q.order_by(models.Alert.created_at.desc()).all()


@router.get("/summary")
def alerts_summary(db: Session = Depends(get_db)):
    alerts = db.query(models.Alert).all()
    counts = {"Critical": 0, "Medium": 0, "Low": 0}
    for a in alerts:
        counts[a.severity] = counts.get(a.severity, 0) + 1
    return {"total": len(alerts), "by_severity": counts}


@router.get("/{alert_id}", response_model=schemas.AlertDetailOut)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).get(alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert


@router.patch("/{alert_id}/status", response_model=schemas.AlertOut)
def update_status(alert_id: int, body: schemas.AlertStatusUpdate, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).get(alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    if body.status not in ("Open", "Investigating", "Closed"):
        raise HTTPException(400, "status must be Open, Investigating, or Closed")
    alert.status = body.status
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/{alert_id}/investigate", response_model=schemas.InvestigateOut)
def investigate(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).get(alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")

    events = sorted(alert.events, key=lambda e: e.timestamp)
    technique_ids = alert.mitre_techniques.split(",") if alert.mitre_techniques else []
    mitre_info = mitre.enrich(technique_ids)

    summary = ai_assistant.explain_alert(alert, events, mitre_info)

    recommendations = [
        f"Isolate host {alert.host} from the network pending review." if alert.host else "Isolate the affected host.",
        "Cross-reference the mapped MITRE techniques against other recent alerts for the same host/user.",
        "Preserve the timeline events below as evidence before remediation.",
    ]
    if alert.status == "Open":
        alert.status = "Investigating"
        db.commit()

    return schemas.InvestigateOut(
        alert_id=alert.id,
        summary=summary,
        timeline=events,
        mitre=mitre_info,
        recommendations=recommendations,
    )


@router.post("/ingest-logs")
def ingest_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload a JSONL Sysmon / Windows Event Log file and run it through detection."""
    content = file.file.read().decode("utf-8", errors="ignore")
    raw_events = []
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw_events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    if not raw_events:
        raise HTTPException(400, "No valid JSON lines found in uploaded file")

    created = log_parser.ingest_and_detect(db, raw_events)
    return {"ingested_events": len(raw_events), "alerts_created": len(created), "alert_ids": [a.id for a in created]}
