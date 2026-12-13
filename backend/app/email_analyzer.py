"""Phishing analysis of a pasted email (full headers + body, or just a body).

Everything here is offline string analysis: nothing in the message is ever
fetched, opened or executed. Links are scored with the existing URL
heuristics, and Received-header IPs are checked against the local intel table.
"""

import email
import email.policy
import ipaddress
import re
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import ioc

RISKY_EXT = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".ps1", ".msi", ".iso", ".img",
             ".lnk", ".hta", ".jar", ".docm", ".xlsm", ".pptm", ".html", ".htm", ".dll", ".com", ".cpl", ".wsf"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".zip"}
URGENCY = ("urgent", "immediately", "within 24 hours", "account suspended", "account will be", "verify your",
           "confirm your", "unusual activity", "unauthorized", "password expires", "final notice", "act now",
           "limited time", "click here", "security alert", "locked", "invoice attached", "payment failed")
FREE_MAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "aol.com", "proton.me",
             "protonmail.com", "mail.com", "gmx.com"}
_URL_RE = re.compile(r"https?://[^\s<>\"')\]]{4,500}", re.I)
_ADDR_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HEADER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{1,40}:\s", re.M)


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: List[Tuple[str, str]] = []   # (href, visible text)
        self._href: Optional[str] = None
        self._text: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def _domain(addr: str) -> str:
    m = _ADDR_RE.search(addr or "")
    return m.group(1).lower() if m else ""


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def _body_parts(msg) -> Tuple[str, str, List[Dict]]:
    text, html, atts = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        ctype = part.get_content_type()
        if name or (part.get_content_disposition() == "attachment"):
            atts.append({"filename": name or "(unnamed)", "content_type": ctype})
            continue
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", "replace")
        if not isinstance(content, str):
            continue
        (html if ctype == "text/html" else text).append(content)
    return "\n".join(text), "\n".join(html), atts


def analyze_email(raw: str) -> Dict:
    raw = raw.replace("\r\n", "\n")
    has_headers = bool(_HEADER_RE.search(raw[:4000])) and raw.lstrip()[:40].count(":") > 0
    reasons: List[str] = []
    risk = 0
    details: Dict = {}

    if has_headers:
        msg = email.message_from_string(raw, policy=email.policy.default)
    else:
        msg = email.message_from_string("Subject: (none)\n\n" + raw, policy=email.policy.default)
        reasons.append("Only a message body was pasted, so sender and authentication checks were skipped. "
                       "Paste the full headers for a stronger result.")

    frm = str(msg.get("From", "") or "")
    reply_to = str(msg.get("Reply-To", "") or "")
    return_path = str(msg.get("Return-Path", "") or "")
    subject = str(msg.get("Subject", "") or "")
    from_dom, reply_dom, rp_dom = _domain(frm), _domain(reply_to), _domain(return_path)
    details.update({"from": frm[:200], "reply_to": reply_to[:200], "return_path": return_path[:200],
                    "subject": subject[:300]})

    text_body, html_body, atts = _body_parts(msg)
    body = (text_body + "\n" + html_body)[:200_000]

    # --- Sender identity ------------------------------------------------
    if has_headers and from_dom:
        display = re.sub(r"<[^>]*>", "", frm).strip().strip('"')
        shown = _ADDR_RE.search(display)
        if shown and shown.group(1).lower() != from_dom:
            reasons.append(f"The display name shows an address ({shown.group(0)}) that differs from the real sender ({from_dom})")
            risk += 25
        low_display = display.lower()
        for brand in ioc.BRAND_KEYWORDS:
            if brand in low_display.replace(" ", "") and brand not in from_dom:
                reasons.append(f"Sender claims to be '{brand}' but the email comes from {from_dom}")
                risk += 25
                break
        squat = ioc._looks_like_typosquat(from_dom)
        if squat:
            reasons.append(f"Sender domain {from_dom} closely resembles '{squat}' (possible look-alike)")
            risk += 30
        if reply_dom and _registrable(reply_dom) != _registrable(from_dom):
            reasons.append(f"Replies go to a different domain ({reply_dom}) than the sender ({from_dom})")
            risk += 20
        if rp_dom and _registrable(rp_dom) != _registrable(from_dom):
            reasons.append(f"Return-Path domain ({rp_dom}) differs from the sender domain ({from_dom})")
            risk += 8
        mid_dom = _domain(str(msg.get("Message-ID", "") or ""))
        if mid_dom and _registrable(mid_dom) != _registrable(from_dom):
            risk += 4

    # --- SPF / DKIM / DMARC ----------------------------------------------
    auth = {"spf": "none", "dkim": "none", "dmarc": "none"}
    auth_blob = " ".join(str(v) for k, v in msg.items() if k.lower() in ("authentication-results", "received-spf", "arc-authentication-results"))
    for key, val in _AUTH_RE.findall(auth_blob):
        auth.setdefault(key.lower(), val.lower())
        if auth[key.lower()] == "none":
            auth[key.lower()] = val.lower()
    if re.search(r"received-spf:\s*(pass|fail|softfail|neutral)", " ".join(f"{k}: {v}" for k, v in msg.items()), re.I):
        m = re.search(r"received-spf:\s*(pass|fail|softfail|neutral)", " ".join(f"{k}: {v}" for k, v in msg.items()), re.I)
        auth["spf"] = m.group(1).lower() if auth["spf"] == "none" else auth["spf"]
    details["authentication"] = auth
    if has_headers:
        if all(v == "none" for v in auth.values()):
            reasons.append("No SPF/DKIM/DMARC results found in the headers (or they were not pasted)")
            risk += 5
        for k, v in auth.items():
            if v in ("fail", "permerror"):
                reasons.append(f"{k.upper()} check FAILED: the sender could not be verified")
                risk += 25
            elif v in ("softfail", "temperror"):
                reasons.append(f"{k.upper()} check soft-failed")
                risk += 12

    # --- Received chain / origin IPs --------------------------------------
    hops = [str(v) for k, v in msg.items() if k.lower() == "received"]
    details["hops"] = len(hops)
    origin_ips = []
    for hop in hops:
        for ip in _IPV4_RE.findall(hop):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.is_global and ip not in origin_ips:
                origin_ips.append(ip)
    details["origin_ips"] = origin_ips[:6]
    for ip in origin_ips[:6]:
        r = ioc.analyze_ip(ip)
        if r.get("risk_score", 0) >= 70:
            reasons.append(f"Mail passed through {ip}, a known malicious address ({'; '.join(r['reasons'][:1])})")
            risk += 40

    # --- Links ---------------------------------------------------------------
    anchors = _Anchors()
    if html_body:
        try:
            anchors.feed(html_body[:200_000])
        except Exception:
            pass
    seen, link_rows = set(), []
    mismatch = 0
    for href, label in anchors.links[:200]:
        if not href.lower().startswith(("http://", "https://")):
            continue
        shown_host = _host_of(label) if re.match(r"^(https?://)?[\w.-]+\.[a-z]{2,}(/|$)", label, re.I) else ""
        real_host = _host_of(href)
        if shown_host and real_host and _registrable(shown_host) != _registrable(real_host):
            mismatch += 1
            reasons.append(f"A link shows '{label[:60]}' but actually goes to {real_host}")
    for url in [h for h, _ in anchors.links] + _URL_RE.findall(body):
        url = url.strip()
        if url.lower().startswith(("http://", "https://")) and url not in seen:
            seen.add(url)
    bad_links = 0
    for url in list(seen)[:10]:
        r = ioc.analyze_url(url)
        link_rows.append({"url": url[:200], "verdict": r["verdict"], "risk_score": r["risk_score"],
                          "reasons": r["reasons"][:3]})
        if r["risk_score"] >= 50:
            bad_links += 1
        elif r["risk_score"] >= 30:
            bad_links += 0.5
    risk += min(mismatch, 2) * 20 + min(int(bad_links * 15), 30)
    if bad_links:
        reasons.append(f"{int(bad_links) or 1} link(s) in the message look suspicious")
    details["links"] = link_rows
    details["link_count"] = len(seen)

    # --- Attachments ----------------------------------------------------------
    for a in atts:
        name = a["filename"].lower()
        ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        parts = name.split(".")
        if len(parts) >= 3 and ("." + parts[-2]) in DOC_EXT and ext in RISKY_EXT:
            reasons.append(f"Attachment '{a['filename']}' hides an executable behind a document-style name")
            risk += 35
        elif ext in RISKY_EXT:
            reasons.append(f"Attachment '{a['filename']}' is a risky file type ({ext})")
            risk += 30
    details["attachments"] = atts[:20]

    # --- Pressure language ----------------------------------------------------
    hay = (subject + " " + body).lower()
    hits = [w for w in URGENCY if w in hay]
    if len(hits) >= 2:
        reasons.append("Pressure or credential-harvesting language: " + ", ".join(f"'{w}'" for w in hits[:4]))
        risk += 10 + min(len(hits) - 2, 2) * 3
    if len(hits) >= 2 and seen:
        reasons.append("Pressure language combined with a link to click")
        risk += 20
    if re.search(r"(password|passcode|login|sign in)", hay) and seen and from_dom in FREE_MAIL:
        reasons.append("Asks for sign-in details from a free-mail address")
        risk += 10

    risk = max(0, min(100, risk))
    if risk >= 60:
        verdict = "Likely Phishing"
    elif risk >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Low Risk"
        if not any("Only a message body" in r for r in reasons):
            reasons.append("No strong phishing signals found. This is not a guarantee: stay cautious with unexpected requests.")
    return {"value": subject[:120] or "(no subject)", "type": "email", "verdict": verdict, "risk_score": risk,
            "reasons": reasons, "details": details}
