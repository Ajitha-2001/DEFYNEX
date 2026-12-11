from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models, schemas, mitre, ai_assistant
from ..database import get_db
from ..rate_limit import limit_ai

router = APIRouter(prefix="/api", tags=["chat", "reports"])


@router.post("/chat", response_model=schemas.ChatOut, dependencies=[Depends(limit_ai)])
def chat(body: schemas.ChatIn, db: Session = Depends(get_db)):
    alert = None
    events = []
    mitre_info = []
    if body.alert_id:
        alert = db.query(models.Alert).get(body.alert_id)
        if alert:
            events = sorted(alert.events, key=lambda e: e.timestamp)
            technique_ids = alert.mitre_techniques.split(",") if alert.mitre_techniques else []
            mitre_info = mitre.enrich(technique_ids)

    db.add(models.ChatMessage(alert_id=body.alert_id, role="user", content=body.message))
    reply = ai_assistant.chat(body.message, alert, events, mitre_info)
    db.add(models.ChatMessage(alert_id=body.alert_id, role="assistant", content=reply))
    db.commit()

    return schemas.ChatOut(reply=reply)


@router.post("/alerts/{alert_id}/report", dependencies=[Depends(limit_ai)])
def generate_report(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).get(alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")

    events = sorted(alert.events, key=lambda e: e.timestamp)
    technique_ids = alert.mitre_techniques.split(",") if alert.mitre_techniques else []
    mitre_info = mitre.enrich(technique_ids)

    report = ai_assistant.generate_report(alert, events, mitre_info)
    report["alert_title"] = alert.title
    report["severity"] = alert.severity
    report["host"] = alert.host
    report["mitre_techniques"] = mitre_info
    report["timeline"] = [
        {"timestamp": e.timestamp.isoformat(), "event_type": e.event_type, "detail": e.detail}
        for e in events
    ]
    return report
