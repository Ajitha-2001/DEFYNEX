"""Analyst authentication: scrypt password hash, server-side sessions in an
HttpOnly cookie, and a per-session CSRF token.

Create the admin password hash once and set it on the backend host:

    python -m app.auth hash-password

then set DEFYNEX_ADMIN_PASSWORD_HASH to the printed value.
"""

import base64
import getpass
import hashlib
import hmac
import logging
import secrets
import sys
from datetime import timedelta
from typing import Optional

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from . import config, models
from .database import get_db

log = logging.getLogger("defynex.auth")

# scrypt parameters (OWASP-recommended minimum: N=2^17, r=8, p=1).
_N, _R, _P, _DKLEN = 2**17, 8, 1, 32
_MAXMEM = 256 * 1024 * 1024


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN, maxmem=_MAXMEM)
    b64 = lambda b: base64.b64encode(b).decode()
    # ":" separators (not "$") so the value is safe in .env / docker-compose files.
    return f"scrypt:{_N}:{_R}:{_P}:{b64(salt)}:{b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, dk_b64 = stored.strip().split(":")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(
            password.encode(), salt=salt, n=int(n), r=int(r), p=int(p),
            dklen=len(expected), maxmem=_MAXMEM,
        )
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


# A fixed dummy hash so a wrong username costs the same time as a wrong
# password (no user-enumeration timing signal).
_DUMMY_HASH = None


def _dummy_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    return _DUMMY_HASH


def _valid_username(name: str) -> bool:
    return 3 <= len(name) <= 40 and all(c.isalnum() or c in "_-" for c in name)


def register_user(db, username: str, password: str) -> tuple[bool, str]:
    """Create a self-registered member. Returns (ok, message)."""
    name = (username or "").strip().lower()
    if not _valid_username(name):
        return False, "Username must be 3-40 letters, numbers, _ or -."
    if len(password or "") < 12:
        return False, "Password must be at least 12 characters."
    if name == config.ADMIN_USERNAME.lower() or name in config.EXTRA_USERS:
        return False, "That username is already taken."
    if db.query(models.User).filter(models.User.username == name).first():
        return False, "That username is already taken."
    db.add(models.User(username=name, password_hash=hash_password(password)))
    db.commit()
    return True, "ok"


def authenticate(username: str, password: str, db=None) -> bool:
    """Admin first, then any member listed in DEFYNEX_USERS.

    A wrong username costs the same time as a wrong password (dummy hash),
    so nobody can tell from timing whether a username exists.
    """
    name = (username or "").strip().lower()
    if name == config.ADMIN_USERNAME.lower():
        if not config.ADMIN_PASSWORD_HASH:
            verify_password(password, _dummy_hash())
            return False
        return verify_password(password, config.ADMIN_PASSWORD_HASH)
    stored = config.EXTRA_USERS.get(name)
    if stored is not None:
        return verify_password(password, stored)
    if db is not None:
        user = db.query(models.User).filter(models.User.username == name).first()
        if user is not None:
            return verify_password(password, user.password_hash)
    verify_password(password, _dummy_hash())
    return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, username: str, ip: str, user_agent: str) -> tuple[str, models.UserSession]:
    now = models.utcnow()
    # Opportunistic cleanup of expired sessions.
    db.query(models.UserSession).filter(models.UserSession.expires_at < now).delete()
    token = secrets.token_urlsafe(32)
    sess = models.UserSession(
        token_hash=_token_hash(token),
        csrf_token=secrets.token_urlsafe(32),
        username=username,
        created_at=now,
        expires_at=now + timedelta(hours=config.SESSION_HOURS),
        ip=ip[:64],
        user_agent=(user_agent or "")[:255],
    )
    db.add(sess)
    db.commit()
    db.refresh(sess)
    return token, sess


def _lookup(request: Request, db: Session) -> Optional[models.UserSession]:
    token = request.cookies.get(config.COOKIE_NAME)
    if not token or len(token) > 128:
        return None
    sess = (
        db.query(models.UserSession)
        .filter(models.UserSession.token_hash == _token_hash(token))
        .first()
    )
    if not sess:
        return None
    if sess.expires_at < models.utcnow():
        db.delete(sess)
        db.commit()
        return None
    return sess


def current_session(request: Request, db: Session = Depends(get_db)) -> Optional[models.UserSession]:
    return _lookup(request, db)


_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def require_user(request: Request, db: Session = Depends(get_db)) -> models.UserSession:
    """Signed-in analyst required. Unsafe methods also need the CSRF header."""
    sess = _lookup(request, db)
    if not sess:
        raise HTTPException(401, "Sign in to continue.")
    if request.method not in _SAFE_METHODS:
        sent = request.headers.get("x-csrf-token", "")
        if not sent or not hmac.compare_digest(sent, sess.csrf_token):
            raise HTTPException(403, "Invalid or missing CSRF token.")
    return sess


def require_reader(request: Request, db: Session = Depends(get_db)) -> Optional[models.UserSession]:
    """Read access: open when DEFYNEX_PUBLIC_READ=true, otherwise sign-in."""
    if config.PUBLIC_READ:
        return _lookup(request, db)
    return require_user(request, db)


def is_admin(sess: Optional[models.UserSession]) -> bool:
    return bool(sess) and sess.username.lower() == config.ADMIN_USERNAME.lower()


def scope_alerts(query, sess: Optional[models.UserSession]):
    """Restrict an Alert query to what this session may see.

    admin -> everything; member -> own uploads; anonymous (public read) ->
    only shared/demo alerts that have no owner."""
    if is_admin(sess):
        return query
    if sess is None:
        return query.filter(models.Alert.owner.is_(None))
    return query.filter(models.Alert.owner == sess.username.lower())


def _cli() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "hash-password":
        pw = getpass.getpass("New admin password: ")
        if len(pw) < 12:
            sys.exit("Use at least 12 characters.")
        if pw != getpass.getpass("Repeat password: "):
            sys.exit("Passwords do not match.")
        print(hash_password(pw))
    else:
        print("usage: python -m app.auth hash-password")


if __name__ == "__main__":
    _cli()
