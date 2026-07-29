from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.orm import relationship
from .database import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)          # Critical / Medium / Low
    status = Column(String, default="Open")             # Open / Investigating / Closed
    source = Column(String, nullable=False)             # e.g. Sysmon, Windows Event Log
    host = Column(String, nullable=True)
    user = Column(String, nullable=True)
    description = Column(Text, nullable=True)
    mitre_techniques = Column(Text, nullable=True)       # comma separated technique IDs
    raw_event_ids = Column(Text, nullable=True)          # comma separated Event.id
    created_at = Column(DateTime, default=datetime.utcnow)

    events = relationship("Event", back_populates="alert", cascade="all, delete-orphan")


class Event(Base):
    """A single parsed log line (Sysmon / Windows Event Log row) tied to an alert's timeline."""
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"))
    timestamp = Column(DateTime, nullable=False)
    event_type = Column(String, nullable=False)
    detail = Column(Text, nullable=False)
    host = Column(String, nullable=True)
    user = Column(String, nullable=True)

    alert = relationship("Alert", back_populates="events")


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=True)
    role = Column(String, nullable=False)   # user / assistant
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
