"""Admin-only views. Every endpoint here requires a signed-in admin
session; normal members and anonymous visitors get 403/401 and never
see other members' details. Password hashes are never returned."""
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import auth, models
from ..database import get_db

router = APIRouter(prefix="/api/admin", tags=["admin"])
log = logging.getLogger("defynex.admin")


def require_admin(sess=Depends(auth.require_user)):
    if not auth.is_admin(sess):
        raise HTTPException(403, "Admin access only.")
    return sess


@router.get("/members")
def list_members(sess=Depends(require_admin), db: Session = Depends(get_db)):
    users = (
        db.query(models.User)
        .order_by(models.User.created_at.desc())
        .limit(500)
        .all()
    )
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    members = []
    for u in users:
        last = (
            db.query(func.max(models.UserSession.created_at))
            .filter(func.lower(models.UserSession.username) == u.username.lower())
            .scalar()
        )
        active = (
            db.query(func.count(models.UserSession.id))
            .filter(
                func.lower(models.UserSession.username) == u.username.lower(),
                models.UserSession.expires_at > now,
            )
            .scalar()
        )
        members.append({
            "username": u.username,
            "registered_at": u.created_at.isoformat() + "Z" if u.created_at else None,
            "last_login_at": last.isoformat() + "Z" if last else None,
            "active_sessions": int(active or 0),
        })
    log.info("admin %r viewed members list (%d)", sess.username, len(members))
    return {"count": len(members), "members": members}
