from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import ai_assistant, auth, mitre, models, schemas
from ..database import get_db
from ..rate_limit import limit_ai
from .alerts import _get_alert

router = APIRouter(prefix="/api", tags=["chat", "reports"])


@router.post("/chat", response_model=schemas.ChatOut, dependencies=[Depends(limit_ai)])
def chat(body: schemas.ChatIn, db: Session = Depends(get_db), sess=Depends(auth.require_user)):
    alert, events, mitre_info = None, [], []
    if body.alert_id:
        alert = _get_alert(db, body.alert_id, sess)
        events = sorted(alert.events, key=lambda e: e.timestamp)
        mitre_info = mitre.enrich([t for t in (alert.mitre_techniques or "").split(",") if t])

    reply, ai_generated = ai_assistant.chat(body.message, alert, events, mitre_info)
    db.add(models.ChatMessage(alert_id=body.alert_id, owner=sess.username.lower(), role="user", content=body.message))
    db.add(models.ChatMessage(alert_id=body.alert_id, owner=sess.username.lower(), role="assistant", content=reply))
    db.commit()
    return schemas.ChatOut(reply=reply, ai_generated=ai_generated)


@router.post("/alerts/{alert_id}/report", dependencies=[Depends(limit_ai)])
def generate_report(alert_id: int, db: Session = Depends(get_db), sess=Depends(auth.require_analyst)):
    alert = _get_alert(db, alert_id, sess)
    events = sorted(alert.events, key=lambda e: e.timestamp)
    mitre_info = mitre.enrich([t for t in (alert.mitre_techniques or "").split(",") if t])

    report = ai_assistant.generate_report(alert, events, mitre_info)
    report.update({
        "alert_id": alert.id,
        "alert_title": alert.title,
        "severity": alert.severity,
        "status": alert.status,
        "host": alert.host,
        "user": alert.user,
        "mitre_techniques": mitre_info,
        "timeline": [
            {"timestamp": e.timestamp.isoformat(), "event_type": e.event_type, "detail": e.detail}
            for e in events
        ],
    })
    return report
