"""Sends verification codes through the Resend HTTPS API (works on hosts that
block outbound SMTP, e.g. Railway). Set RESEND_API_KEY and DEFYNEX_MAIL_FROM
(an address on a domain verified in Resend)."""

import logging

import httpx

from . import config

log = logging.getLogger("defynex.mail")


def configured() -> bool:
    return bool(config.RESEND_API_KEY and config.MAIL_FROM)


def send_code(email: str, code: str) -> bool:
    if not configured():
        if not config.IS_PRODUCTION:
            log.warning("DEV MODE: verification code for %s is %s", email, code)
            return True
        log.error("RESEND_API_KEY / DEFYNEX_MAIL_FROM not set; cannot send verification email.")
        return False
    try:
        resp = httpx.post(
            "https://api.resend.com/emails",
            headers={"Authorization": f"Bearer {config.RESEND_API_KEY}"},
            json={
                "from": config.MAIL_FROM,
                "to": [email],
                "subject": f"{code} is your Defynex verification code",
                "text": (
                    f"Your Defynex verification code is {code}.\n\n"
                    f"It expires in {config.CODE_TTL_MINUTES} minutes. "
                    "If you did not request it, you can ignore this email."
                ),
            },
            timeout=15,
            follow_redirects=False,
        )
        resp.raise_for_status()
        return True
    except Exception as exc:
        log.error("verification email failed: %s", type(exc).__name__)
        return False
