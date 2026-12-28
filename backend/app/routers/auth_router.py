import base64
import hmac
import json
import logging
import secrets
import time
from urllib.parse import urlencode

import httpx

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from .. import auth, config, emailcheck, mailer, models, schemas
from ..database import get_db
from ..rate_limit import check, client_ip, limit_login, limit_register

router = APIRouter(prefix="/api/auth", tags=["auth"])
log = logging.getLogger("defynex.auth")


def _session_out(sess) -> schemas.SessionOut:
    if not sess:
        return schemas.SessionOut(authenticated=False, public_read=config.PUBLIC_READ, allow_register=config.ALLOW_REGISTER, google_enabled=config.GOOGLE_ENABLED and config.ALLOW_REGISTER, is_admin=False)
    return schemas.SessionOut(
        authenticated=True,
        username=sess.username,
        csrf_token=sess.csrf_token,
        expires_at=sess.expires_at,
        public_read=config.PUBLIC_READ,
        allow_register=config.ALLOW_REGISTER,
        google_enabled=config.GOOGLE_ENABLED and config.ALLOW_REGISTER,
        is_admin=auth.is_admin(sess),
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


def _start_session(db, request, response, username: str):
    ip = client_ip(request)
    token, sess = auth.create_session(db, username, ip, request.headers.get("user-agent", ""))
    _set_cookie(response, token)
    return sess


def _set_cookie(response, token: str):
    response.set_cookie(
        key=config.COOKIE_NAME, value=token, max_age=config.SESSION_HOURS * 3600,
        httponly=True, secure=config.COOKIE_SECURE, samesite="strict", path="/",
    )


@router.post("/register/start", status_code=202, dependencies=[Depends(limit_register)])
def register_start(body: schemas.RegisterStartIn, db: Session = Depends(get_db)):
    """Step 1 of email sign-up: validate the address and email a 6-digit code."""
    if not config.ALLOW_REGISTER:
        raise HTTPException(403, "Registration is closed.")
    ok, email = emailcheck.validate(body.email)
    if not ok:
        raise HTTPException(422, email)
    if not mailer.configured() and config.IS_PRODUCTION:
        raise HTTPException(503, "Email sign-up is not available right now.")
    check(f"register:email:{email}", 5)  # per address per hour
    code = auth.start_signup(db, email, body.password)
    if code and not mailer.send_code(email, code):
        raise HTTPException(503, "Could not send the verification email. Try again later.")
    # Same answer whether or not the address already has an account.
    return {"detail": "If this address can be registered, a verification code has been sent."}


@router.post("/register/verify", response_model=schemas.SessionOut, dependencies=[Depends(limit_login)])
def register_verify(body: schemas.RegisterVerifyIn, request: Request, response: Response, db: Session = Depends(get_db)):
    """Step 2: the right code creates the account and signs the user in."""
    if not config.ALLOW_REGISTER:
        raise HTTPException(403, "Registration is closed.")
    ok, email = emailcheck.validate(body.email)
    if not ok:
        raise HTTPException(422, email)
    done, msg = auth.finish_signup(db, email, body.code)
    if not done:
        raise HTTPException(400, msg)
    sess = _start_session(db, request, response, email)
    log.info("registered user=%r from %s", email, client_ip(request))
    return _session_out(sess)


# ---------------------------------------------------------------- Google
_GOOGLE_STATE_COOKIE = "dfx_oauth_state"
_GOOGLE_ISSUERS = {"accounts.google.com", "https://accounts.google.com"}


def _back(fragment: str) -> RedirectResponse:
    return RedirectResponse(config.FRONTEND_URL.rstrip("/") + "/#" + fragment, status_code=303)


@router.get("/google/start")
def google_start():
    if not config.GOOGLE_ENABLED or not config.ALLOW_REGISTER:
        raise HTTPException(404, "Google sign-in is not enabled.")
    state = secrets.token_urlsafe(24)
    query = urlencode({
        "client_id": config.GOOGLE_CLIENT_ID, "redirect_uri": config.GOOGLE_REDIRECT_URI,
        "response_type": "code", "scope": "openid email", "state": state,
        "prompt": "select_account",
    })
    resp = RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?" + query, status_code=303)
    # Lax (not Strict): the cookie must come back on Google's cross-site redirect.
    resp.set_cookie(_GOOGLE_STATE_COOKIE, state, max_age=600, httponly=True,
                    secure=config.COOKIE_SECURE, samesite="lax", path="/api/auth/google")
    return resp


@router.get("/google/callback")
def google_callback(request: Request, db: Session = Depends(get_db), code: str = "", state: str = ""):
    cookie = request.cookies.get(_GOOGLE_STATE_COOKIE, "")
    if not (config.GOOGLE_ENABLED and config.ALLOW_REGISTER and code and state and cookie
            and hmac.compare_digest(state, cookie)):
        return _back("auth=failed")
    try:
        r = httpx.post("https://oauth2.googleapis.com/token", data={
            "code": code, "client_id": config.GOOGLE_CLIENT_ID,
            "client_secret": config.GOOGLE_CLIENT_SECRET,
            "redirect_uri": config.GOOGLE_REDIRECT_URI, "grant_type": "authorization_code",
        }, timeout=15, follow_redirects=False)
        r.raise_for_status()
        # The ID token came straight from Google's token endpoint over TLS, so
        # (per Google's docs) its signature need not be re-verified; claims are.
        payload = r.json()["id_token"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except Exception as exc:
        log.warning("google sign-in failed: %s", type(exc).__name__)
        return _back("auth=failed")
    email = str(claims.get("email", "")).strip().lower()
    ok, email = emailcheck.validate(email)
    if (claims.get("iss") not in _GOOGLE_ISSUERS or claims.get("aud") != config.GOOGLE_CLIENT_ID
            or claims.get("exp", 0) < time.time() or claims.get("email_verified") is not True or not ok):
        return _back("auth=failed")
    auth.get_or_create_google_user(db, email)
    token, _sess = auth.create_session(db, email, client_ip(request), request.headers.get("user-agent", ""))
    resp = _back("auth=ok")
    _set_cookie(resp, token)
    resp.delete_cookie(_GOOGLE_STATE_COOKIE, path="/api/auth/google")
    log.info("google sign-in user=%r", email)
    return resp


@router.post("/logout", status_code=204)
def logout(db: Session = Depends(get_db), sess=Depends(auth.require_user)):
    db.delete(sess)
    db.commit()
    resp = Response(status_code=204)
    resp.delete_cookie(config.COOKIE_NAME, path="/", secure=config.COOKIE_SECURE, httponly=True, samesite="strict")
    return resp
