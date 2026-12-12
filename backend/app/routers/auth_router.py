import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from .. import auth, config, models, schemas
from ..database import get_db
from ..rate_limit import check, client_ip, limit_login, limit_register

router = APIRouter(prefix="/api/auth", tags=["auth"])
log = logging.getLogger("defynex.auth")


def _session_out(sess) -> schemas.SessionOut:
    if not sess:
        return schemas.SessionOut(authenticated=False, public_read=config.PUBLIC_READ, allow_register=config.ALLOW_REGISTER)
    return schemas.SessionOut(
        authenticated=True,
        username=sess.username,
        csrf_token=sess.csrf_token,
        expires_at=sess.expires_at,
        public_read=config.PUBLIC_READ,
        allow_register=config.ALLOW_REGISTER,
    )


@router.get("/session", response_model=schemas.SessionOut)
def get_session(sess=Depends(auth.current_session)):
    return _session_out(sess)


@router.post("/login", response_model=schemas.SessionOut, dependencies=[Depends(limit_login)])
def login(body: schemas.LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    check(f"login:user:{body.username.strip().lower()[:40]}", config.LOGIN_LIMIT_PER_15_MIN * 2, window=900)
    if not auth.authenticate(body.username, body.password, db):
        log.warning("failed sign-in for user=%r from %s", body.username[:40], ip)
        raise HTTPException(401, "Incorrect username or password.")
    # Rotate: drop any session cookie the browser already had.
    old = request.cookies.get(config.COOKIE_NAME)
    if old:
        db.query(models.UserSession).filter(
            models.UserSession.token_hash == auth._token_hash(old)
        ).delete()
    token, sess = auth.create_session(db, body.username, ip, request.headers.get("user-agent", ""))
    response.set_cookie(
        key=config.COOKIE_NAME,
        value=token,
        max_age=config.SESSION_HOURS * 3600,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    log.info("sign-in user=%r from %s", body.username[:40], ip)
    return _session_out(sess)


@router.post("/register", response_model=schemas.SessionOut, dependencies=[Depends(limit_register)])
def register(body: schemas.RegisterIn, request: Request, response: Response, db: Session = Depends(get_db)):
    """Self-service sign-up. Only available while DEFYNEX_ALLOW_REGISTER is
    true (it is false by default). Members only see their own uploads."""
    if not config.ALLOW_REGISTER:
        raise HTTPException(403, "Registration is closed.")
    ok, msg = auth.register_user(db, body.username, body.pw)
    if not ok:
        raise HTTPException(409, msg)
    ip = client_ip(request)
    token, sess = auth.create_session(db, body.username.strip().lower(), ip, request.headers.get("user-agent", ""))
    response.set_cookie(
        key=config.COOKIE_NAME,
        value=token,
        max_age=config.SESSION_HOURS * 3600,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    log.info("registered user=%r from %s", body.username[:40], ip)
    return _session_out(sess)


@router.post("/logout", status_code=204)
def logout(db: Session = Depends(get_db), sess=Depends(auth.require_user)):
    db.delete(sess)
    db.commit()
    resp = Response(status_code=204)
    resp.delete_cookie(config.COOKIE_NAME, path="/", secure=config.COOKIE_SECURE, httponly=True, samesite="strict")
    return resp
