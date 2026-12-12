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
import re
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


def _code_hash(email: str, code: str) -> str:
    # Keyed with the salt-free email so a leaked table cannot be brute-forced
    # offline without also knowing the per-row email (6 digits are still weak
    # alone, which is why attempts are capped and codes expire quickly).
    return hmac.new(email.encode(), code.encode(), hashlib.sha256).hexdigest()


def user_exists(db, email: str) -> bool:
    if email == config.ADMIN_USERNAME.lower() or email in config.EXTRA_USERS:
        return True
    return db.query(models.User).filter(models.User.username == email).first() is not None


def start_signup(db, email: str, password: str) -> Optional[str]:
    """Store a pending signup and return the 6-digit code to email, or None
    when no email should be sent (e.g. the address already has an account)."""
    now = models.utcnow()
    db.query(models.PendingSignup).filter(models.PendingSignup.expires_at < now).delete()
    if user_exists(db, email):
        db.commit()
        return None
    code = f"{secrets.randbelow(10**6):06d}"
    row = db.query(models.PendingSignup).filter(models.PendingSignup.email == email).first()
    if row and (now - row.sent_at).total_seconds() < 60:
        raise HTTPException(429, "Please wait a minute before requesting another code.")
    if row is None:
        row = models.PendingSignup(email=email)
        db.add(row)
    row.code_hash = _code_hash(email, code)
    row.password_hash = hash_password(password)
    row.attempts = 0
    row.sent_at = now
    row.expires_at = now + timedelta(minutes=config.CODE_TTL_MINUTES)
    db.commit()
    return code


def finish_signup(db, email: str, code: str) -> tuple[bool, str]:
    """Check the code and create the account. Returns (ok, message)."""
    row = db.query(models.PendingSignup).filter(models.PendingSignup.email == email).first()
    if row is None or row.expires_at < models.utcnow():
        return False, "That code has expired. Request a new one."
    row.attempts += 1
    if row.attempts > config.CODE_MAX_ATTEMPTS:
        db.delete(row)
        db.commit()
        return False, "Too many wrong codes. Request a new one."
    if not hmac.compare_digest(row.code_hash, _code_hash(email, code)):
        db.commit()
        return False, "Incorrect code."
    if not user_exists(db, email):
        db.add(models.User(username=email, password_hash=row.password_hash))
    db.delete(row)
    db.commit()
    return True, "ok"


def get_or_create_google_user(db, email: str) -> None:
    if not user_exists(db, email):
        # "!" can never be a valid scrypt hash, so password sign-in is impossible.
        db.add(models.User(username=email, password_hash="!"))
        db.commit()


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


def is_admin(sess: Optional[models.UserSession]) -> bool:
    return bool(sess) and sess.username.lower() == config.ADMIN_USERNAME.lower()


ANON_COOKIE = "__Host-dfx_anon" if config.COOKIE_SECURE else "dfx_anon"
_ANON_RE = re.compile(r"^[A-Za-z0-9_-]{20,64}$")


class Actor:
    """Who is making a request: a signed-in user, or an anonymous visitor
    identified only by a random cookie (so their uploads stay theirs)."""

    def __init__(self, sess: Optional[models.UserSession], anon_id: Optional[str]):
        self.sess = sess
        self.anon_id = anon_id

    @property
    def signed_in(self) -> bool:
        return self.sess is not None

    @property
    def is_admin(self) -> bool:
        return is_admin(self.sess)

    @property
    def owner(self) -> Optional[str]:
        if self.sess:
            return self.sess.username.lower()
        return f"anon:{self.anon_id}" if self.anon_id else None

    def ensure_owner(self, response) -> str:
        """Give an anonymous visitor a private id the first time they upload."""
        if not self.sess and not self.anon_id:
            self.anon_id = secrets.token_urlsafe(24)
            response.set_cookie(
                ANON_COOKIE, self.anon_id, max_age=30 * 86400, httponly=True,
                secure=config.COOKIE_SECURE, samesite="strict", path="/",
            )
        return self.owner


def get_actor(request: Request, db: Session = Depends(get_db)) -> Actor:
    """Anyone may call this: signed in, or anonymous."""
    anon = request.cookies.get(ANON_COOKIE, "")
    return Actor(_lookup(request, db), anon if _ANON_RE.match(anon) else None)


def write_actor(request: Request, db: Session = Depends(get_db)) -> Actor:
    """For state-changing calls open to everyone. Signed-in users must send
    their CSRF token; anonymous visitors must send the X-Defynex header, which
    a foreign website cannot add to a cross-origin request without CORS
    approval (and the Origin allow-list plus SameSite=Strict cookies back it up)."""
    actor = get_actor(request, db)
    if actor.sess:
        sent = request.headers.get("x-csrf-token", "")
        if not sent or not hmac.compare_digest(sent, actor.sess.csrf_token):
            raise HTTPException(403, "Invalid or missing CSRF token.")
    elif request.headers.get("x-defynex") != "1":
        raise HTTPException(403, "Missing request header.")
    return actor


def ai_actor(actor: Actor = Depends(write_actor)) -> Actor:
    """AI features (chat, AI summaries, reports) need a signed-in account."""
    if not actor.sess:
        raise HTTPException(401, "Sign in to use the AI assistant.")
    return actor


def scope_alerts(query, actor: "Actor"):
    """What this visitor may see: shared demo alerts (no owner) plus their
    own uploads. The admin sees everything."""
    if actor.is_admin:
        return query
    if actor.owner is None:
        return query.filter(models.Alert.owner.is_(None))
    return query.filter(models.Alert.owner.is_(None) | (models.Alert.owner == actor.owner))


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
