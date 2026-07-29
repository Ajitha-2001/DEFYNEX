from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel


class EventOut(BaseModel):
    id: int
    timestamp: datetime
    event_type: str
    detail: str
    host: Optional[str] = None
    user: Optional[str] = None

    class Config:
        from_attributes = True


class AlertOut(BaseModel):
    id: int
    title: str
    severity: str
    status: str
    source: str
    host: Optional[str] = None
    user: Optional[str] = None
    description: Optional[str] = None
    mitre_techniques: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


class AlertDetailOut(AlertOut):
    events: List[EventOut] = []


class InvestigateOut(BaseModel):
    alert_id: int
    summary: str
    timeline: List[EventOut]
    mitre: List[dict]
    recommendations: List[str]


class ChatIn(BaseModel):
    alert_id: Optional[int] = None
    message: str


class ChatOut(BaseModel):
    reply: str


class IOCQuery(BaseModel):
    value: str
    type: str  # "ip" | "url" | "hash"


class IOCResult(BaseModel):
    value: str
    type: str
    verdict: str
    risk_score: int
    reasons: List[str]
    details: dict


class AlertStatusUpdate(BaseModel):
    status: str
