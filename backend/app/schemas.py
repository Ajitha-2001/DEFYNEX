from datetime import datetime
from typing import Optional, List, Literal

from pydantic import BaseModel, ConfigDict, Field

from . import config

Severity = Literal["Critical", "Medium", "Low"]
Status = Literal["Open", "Investigating", "Closed"]


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    timestamp: datetime
    event_type: str
    detail: str
    host: Optional[str] = None
    user: Optional[str] = None


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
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


class AlertDetailOut(AlertOut):
    events: List[EventOut] = []


class InvestigateOut(BaseModel):
    alert_id: int
    summary: str
    ai_generated: bool
    timeline: List[EventOut]
    mitre: List[dict]
    recommendations: List[str]


class ChatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: Optional[int] = Field(default=None, ge=1)
    message: str = Field(..., min_length=1, max_length=config.MAX_CHAT_CHARS)


class ChatOut(BaseModel):
    reply: str
    ai_generated: bool


class IOCQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str = Field(..., min_length=1, max_length=config.MAX_IOC_CHARS)
    type: Literal["ip", "url", "hash"]


class IOCResult(BaseModel):
    value: str
    type: str
    verdict: str
    risk_score: int
    reasons: List[str]
    details: dict


class AlertStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Status


class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    username: str = Field(..., min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_-]+$")
    pw: str = Field(..., min_length=12, max_length=256, alias="password")


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=1, max_length=256)


class SessionOut(BaseModel):
    authenticated: bool
    username: Optional[str] = None
    csrf_token: Optional[str] = None
    expires_at: Optional[datetime] = None
    public_read: bool
    allow_register: bool = False
