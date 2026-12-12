from datetime import datetime, timezone

from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.orm import relationship

from .database import Base


def utcnow() -> datetime:
    # Naive UTC, consistent with what SQLite stores.
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(300), nullable=False)
    severity = Column(String(16), nullable=False, index=True)   # Critical / Medium / Low
    status = Column(String(16), default="Open", index=True)      # Open / Investigating / Closed
    source = Column(String(120), nullable=False)
    host = Column(String(255), nullable=True, index=True)
    user = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    mitre_techniques = Column(Text, nullable=True)       # comma separated technique IDs
    raw_event_ids = Column(Text, nullable=True)
    # Cached AI investigation summary, so re-opening an alert does not
    # spend AI quota every time.
    ai_summary = Column(Text, nullable=True)
    # Username of the analyst who uploaded the logs. NULL = shared/demo data
    # (visible to everyone allowed to read, and to the admin).
    owner = Column(String(120), nullable=True, index=True)
    created_at = Column(DateTime, default=utcnow, index=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    events = relationship("Event", back_populates="alert", cascade="all, delete-orphan")


class Event(Base):
    """A single parsed log line tied to an alert's timeline."""
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), index=True)
    timestamp = Column(DateTime, nullable=False)
    event_type = Column(String(64), nullable=False)
    detail = Column(Text, nullable=False)
    host = Column(String(255), nullable=True)
    user = Column(String(255), nullable=True)

    alert = relationship("Alert", back_populates="events")


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=True)
    owner = Column(String(120), nullable=True, index=True)
    role = Column(String(16), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, default=utcnow)


class User(Base):
    """A self-registered member account. Password is a scrypt hash only —
    the plain password is never stored. Admin / DEFYNEX_USERS accounts are
    NOT stored here; they are checked in auth.authenticate()."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String(40), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)


class UserSession(Base):
    """Server-side analyst session. Only a SHA-256 hash of the session token
    is stored, so a leaked database cannot be replayed as live sessions."""
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    csrf_token = Column(String(64), nullable=False)
    username = Column(String(120), nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    ip = Column(String(64), nullable=True)
    user_agent = Column(String(255), nullable=True)


class PendingSignup(Base):
    """An email address waiting for its verification code. Only hashes are
    stored: the code is HMAC'd and the password is scrypt-hashed."""
    __tablename__ = "pending_signups"

    id = Column(Integer, primary_key=True)
    email = Column(String(120), unique=True, nullable=False, index=True)
    code_hash = Column(String(64), nullable=False)
    password_hash = Column(String(255), nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    sent_at = Column(DateTime, default=utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
