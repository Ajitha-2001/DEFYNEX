import json
from collections import Counter
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import ai_assistant, auth, config, log_parser, mitre, models, schemas
from ..database import get_db
from .. import rate_limit
from ..rate_limit import limit_general, limit_ingest

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _get_alert(db: Session, alert_id: int, actor, write: bool = False) -> models.Alert:
    alert = auth.scope_alerts(db.query(models.Alert), actor).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    if write and not _owns(alert, actor):
        raise HTTPException(403, "Shared demo alerts are read-only.")
    return alert


def _owns(alert: models.Alert, actor) -> bool:
    return actor.is_admin or (alert.owner is not None and alert.owner == actor.owner)


@router.get("", response_model=List[schemas.AlertOut])
def list_alerts(
    severity: Optional[schemas.Severity] = None,
    status: Optional[schemas.Status] = None,
    q: Optional[str] = Query(default=None, max_length=120),
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    actor=Depends(auth.get_actor),
):
    query = auth.scope_alerts(db.query(models.Alert), actor)
    if severity:
        query = query.filter(models.Alert.severity == severity)
    if status:
        query = query.filter(models.Alert.status == status)
    if q:
        # Bound parameter; LIKE wildcards in the input are escaped.
        needle = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.filter(
            models.Alert.title.ilike(needle, escape="\\") | models.Alert.host.ilike(needle, escape="\\")
        )
    return query.order_by(models.Alert.created_at.desc(), models.Alert.id.desc()).offset(offset).limit(limit).all()


@router.get("/summary")
def alerts_summary(db: Session = Depends(get_db), actor=Depends(auth.get_actor)):
    base = auth.scope_alerts(db.query(models.Alert), actor)
    ids_q = base.with_entities(models.Alert.id).scalar_subquery()
    by_sev = dict(base.with_entities(models.Alert.severity, func.count()).group_by(models.Alert.severity).all())
    by_status = dict(base.with_entities(models.Alert.status, func.count()).group_by(models.Alert.status).all())
    techniques = Counter()
    for (ids,) in base.with_entities(models.Alert.mitre_techniques).all():
        for tid in (ids or "").split(","):
            if tid:
                techniques[tid] += 1
    tactics = Counter()
    for tid, n in techniques.items():
        tactics[mitre.TECHNIQUES.get(tid, {}).get("tactic", "Unknown")] += n
    hosts = base.with_entities(func.count(func.distinct(models.Alert.host))).scalar() or 0
    events = db.query(func.count(models.Event.id)).filter(models.Event.alert_id.in_(ids_q)).scalar() or 0
    return {
        "total": sum(by_sev.values()),
        "by_severity": {k: by_sev.get(k, 0) for k in ("Critical", "Medium", "Low")},
        "by_status": {k: by_status.get(k, 0) for k in ("Open", "Investigating", "Closed")},
        "top_techniques": [
            {"id": tid, "count": n, **mitre.TECHNIQUES.get(tid, {"name": "Unknown", "tactic": "Unknown"})}
            for tid, n in techniques.most_common(6)
        ],
        "by_tactic": dict(tactics.most_common()),
        "hosts": hosts,
        "events": events,
    }


@router.get("/{alert_id}", response_model=schemas.AlertDetailOut)
def get_alert(alert_id: int, db: Session = Depends(get_db), actor=Depends(auth.get_actor)):
    alert = _get_alert(db, alert_id, actor)
    alert.events.sort(key=lambda e: e.timestamp)
    return alert


@router.patch("/{alert_id}/status", response_model=schemas.AlertOut, dependencies=[Depends(limit_general)])
def update_status(alert_id: int, body: schemas.AlertStatusUpdate, db: Session = Depends(get_db),
                  actor=Depends(auth.write_actor)):
    alert = _get_alert(db, alert_id, actor, write=True)
    alert.status = body.status
    db.commit()
    db.refresh(alert)
    return alert


@router.post(
    "/{alert_id}/investigate",
    response_model=schemas.InvestigateOut,
    dependencies=[Depends(limit_general)],
)
def investigate(alert_id: int, refresh: bool = False, db: Session = Depends(get_db),
                actor=Depends(auth.write_actor)):
    """Open to everyone. The AI-written summary is only generated for signed-in
    accounts; visitors get the rule-based summary (no AI quota spent)."""
    alert = _get_alert(db, alert_id, actor)
    owns = _owns(alert, actor)
    events = sorted(alert.events, key=lambda e: e.timestamp)
    technique_ids = [t for t in (alert.mitre_techniques or "").split(",") if t]
    mitre_info = mitre.enrich(technique_ids)

    ai_generated = True
    if alert.ai_summary and not refresh:
        summary = alert.ai_summary
    else:
        if actor.signed_in:
            # Signed-in users spend AI quota, so they are rate limited like chat.
            rate_limit.limit_ai_for(actor)
        summary, ai_generated = ai_assistant.explain_alert(alert, events, mitre_info, use_ai=actor.signed_in)
        if ai_generated and owns:
            alert.ai_summary = summary

    recommendations = [
        f"Isolate host {alert.host} from the network pending review." if alert.host else "Isolate the affected host.",
        "Reset credentials for the user accounts that appear in the timeline.",
        "Hunt for the mapped MITRE techniques on other hosts in the same time window.",
        "Preserve the timeline events as evidence before remediation.",
    ]
    if owns and alert.status == "Open":
        alert.status = "Investigating"
    db.commit()

    return schemas.InvestigateOut(
        alert_id=alert.id,
        summary=summary,
        ai_generated=ai_generated,
        timeline=events,
        mitre=mitre_info,
        recommendations=recommendations,
    )


ALLOWED_EXTENSIONS = (".jsonl", ".json", ".log", ".txt", ".ndjson")


@router.post("/ingest-logs", dependencies=[Depends(limit_ingest)])
async def ingest_logs(response: Response, file: UploadFile = File(...), db: Session = Depends(get_db),
                      actor=Depends(auth.write_actor)):
    """Upload a JSONL Sysmon / Windows Event Log file and run it through detection."""
    filename = (file.filename or "").lower()
    if not filename.endswith(ALLOWED_EXTENSIONS):
        raise HTTPException(400, "Upload a JSONL log file (.jsonl, .ndjson, .json, .log or .txt).")
    data = await file.read(config.MAX_UPLOAD_BYTES + 1)
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"File is larger than {config.MAX_UPLOAD_BYTES // 1024} KB. Split it and upload in parts.")
    try:
        content = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(400, "File must be UTF-8 encoded text.")

    raw_events, skipped = [], 0
    stripped = content.strip()
    # Accept a JSON array as well as JSON Lines.
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            raise HTTPException(400, "Could not parse the JSON array in this file.")
        candidates = parsed if isinstance(parsed, list) else []
    else:
        candidates = []
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                candidates.append(json.loads(line))
            except json.JSONDecodeError:
                skipped += 1
    for ev in candidates:
        if isinstance(ev, dict):
            raw_events.append(ev)
        else:
            skipped += 1
        if len(raw_events) > config.MAX_UPLOAD_EVENTS:
            raise HTTPException(413, f"File contains more than {config.MAX_UPLOAD_EVENTS} events. Split it and upload in parts.")
    if not raw_events:
        raise HTTPException(400, "No valid JSON events found in the uploaded file.")

    created = log_parser.ingest_and_detect(db, raw_events, owner=actor.ensure_owner(response))
    return {
        "ingested_events": len(raw_events),
        "skipped_lines": skipped,
        "alerts_created": len(created),
        "alert_ids": [a.id for a in created],
    }
