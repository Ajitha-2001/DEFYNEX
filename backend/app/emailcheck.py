"""Email address validation and disposable-domain blocking.

A blocklist cannot catch every throwaway service, so the real proof of a
genuine mailbox is the verification code we send. The list simply stops the
well-known temp-mail providers up front. Extend it at runtime with
DEFYNEX_BLOCKED_EMAIL_DOMAINS (comma separated), or restrict sign-ups to
specific providers with DEFYNEX_ALLOWED_EMAIL_DOMAINS.
"""

import re

from . import config

_EMAIL_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+)$")

DISPOSABLE_DOMAINS = frozenset("""
10minutemail.com 10minutemail.net 10minemail.com 20minutemail.com 33mail.com
anonbox.net anonymbox.com binkmail.com bobmail.info boximail.com burnermail.io
byom.de chacuo.net clrmail.com cool.fr.nf courriel.fr.nf crazymailing.com
deadaddress.com despam.it discard.email discardmail.com disposable.com
disposableemailaddresses.com dispostable.com dodgit.com dropmail.me
dumpmail.de e4ward.com emailondeck.com emailfake.com emailtemporanea.com
emltmp.com fakeinbox.com fakemail.net fakemailgenerator.com filzmail.com
fivemail.de getairmail.com getnada.com guerrillamail.biz guerrillamail.com
guerrillamail.de guerrillamail.info guerrillamail.net guerrillamail.org
guerrillamailblock.com harakirimail.com hidemail.de imgof.com incognitomail.com
inboxalias.com inboxbear.com incognitomail.org instant-mail.de jetable.org
kasmail.com klzlk.com kulturbetrieb.info mail-temporaire.fr mail.tm
mail7.io mailcatch.com maildrop.cc mailexpire.com mailforspam.com mailinator.com
mailinator.net mailinator2.com mailmoat.com mailnesia.com mailnull.com
mailsac.com mailtemp.info mailtothis.com mintemail.com moakt.com mohmal.com
mt2015.com mytemp.email mytrashmail.com nada.email nospam.ze.tc
notmailinator.com owlpic.com pokemail.net proxymail.eu putthisinyouremail.com
rcpt.at reallymymail.com rmqkr.net safetymail.info sharklasers.com
shieldedmail.com sneakemail.com sogetthis.com spam4.me spamavert.com
spambog.com spambox.us spamcero.com spamex.com spamfree24.org spamgourmet.com
spamherelots.com spamhole.com spaml.com spamspot.com spamthis.co.uk
supermailer.jp suremail.info tafmail.com teleworm.us temp-mail.io
temp-mail.org temp-mail.ru tempail.com tempe-mail.com tempemail.co.za
tempemail.com tempemail.net tempinbox.com tempmail.com tempmail.de
tempmail.dev tempmail.eu tempmail.net tempmail.plus tempmailaddress.com
tempmailo.com tempr.email tempsky.com thankyou2010.com thisisnotmyrealemail.com
throwam.com throwawaymail.com throwawayemailaddress.com tmail.ws tmailinator.com
tmpmail.net tmpmail.org trash-mail.at trash-mail.com trash-mail.de
trashmail.at trashmail.com trashmail.de trashmail.io trashmail.me trashmail.net
trashmail.org trashmailer.com trbvm.com trillianpro.com twinmail.de
tyldd.com uggsrock.com veryrealemail.com wegwerfmail.de wegwerfmail.net
wegwerfmail.org wh4f.org wetrainbayarea.com wuzupmail.net yopmail.com
yopmail.fr yopmail.net yuurok.com zehnminutenmail.de zippymail.info
zoemail.org fakemailbox.com burnmail.org mailpoof.com emailnator.com
mailtm.com guerrillamail.ch cuvox.de dayrep.com einrot.com fleckens.hu
gustr.com jourrapide.com rhyta.com superrito.com armyspy.com
""".split())


def normalize(email: str) -> str:
    return (email or "").strip().lower()


def validate(email: str) -> tuple[bool, str]:
    """Return (ok, normalized_email_or_error_message)."""
    e = normalize(email)
    if len(e) > 120:
        return False, "That email address is too long."
    m = _EMAIL_RE.match(e)
    if not m or ".." in e or e.startswith(".") or "." == e.split("@")[0][-1:]:
        return False, "Enter a valid email address."
    domain = m.group(1)
    blocked = DISPOSABLE_DOMAINS | config.BLOCKED_EMAIL_DOMAINS
    parts = domain.split(".")
    # Block the domain and any parent (sub.mailinator.com).
    if any(".".join(parts[i:]) in blocked for i in range(len(parts) - 1)):
        return False, "Temporary or disposable email addresses are not allowed. Use a real address such as Gmail or Outlook."
    allowed = config.ALLOWED_EMAIL_DOMAINS
    if allowed and domain not in allowed:
        return False, "Sign-up is limited to specific email providers."
    return True, e
