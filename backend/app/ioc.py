import difflib
import ipaddress
import logging
import os
import re
from typing import Dict, Optional
from urllib.parse import urlsplit

import httpx

log = logging.getLogger("defynex.ioc")

VT_API_KEY = os.getenv("VT_API_KEY", "")

# Local threat-intel table. Live VirusTotal enrichment is used when VT_API_KEY is set.
KNOWN_MALICIOUS_IPS = {
    "185.201.10.50": {"country": "Russia", "threat": "Botnet, Credential Theft"},
    "45.155.205.233": {"country": "Netherlands", "threat": "C2 Infrastructure"},
}

KNOWN_MALICIOUS_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f": "EICAR test file",
    "5f4dcc3b5aa765d61d8327deb882cf99": "Common weak-password hash (not malware, flagged for hygiene)",
}

BRAND_KEYWORDS = ["paypal", "google", "microsoft", "apple", "amazon", "bankofamerica", "chase", "netflix"]
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".zip", ".rest", ".gq", ".tk", ".loan", ".mov", ".cf", ".ml", ".buzz", ".sbs", ".icu", ".quest", ".cyou")
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy"}
CRED_WORDS = ("login", "signin", "secure", "verify", "account", "update", "wallet", "password")

_HASH_RE = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$")
_LEET_TABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


def _looks_like_typosquat(host: str) -> Optional[str]:
    labels = host.lower().split(".")
    registrable = labels[-2] if len(labels) >= 2 else labels[0]
    tokens = [t for t in re.split(r"[^a-z0-9]+", ".".join(labels[:-1]) or registrable) if t]
    for token in tokens:
        normalized = token.translate(_LEET_TABLE)
        for brand in BRAND_KEYWORDS:
            if token == brand and registrable == brand:
                continue  # the real brand domain
            if normalized == brand and token != brand:
                return brand
            if normalized != brand and difflib.SequenceMatcher(None, normalized, brand).ratio() > 0.8:
                return brand
            if token == brand and registrable != brand:
                return brand  # brand used as a sub-label of another domain
    return None


def _verdict(risk: int) -> str:
    return "High Risk" if risk >= 50 else "Suspicious" if risk >= 20 else "Low Risk"


def analyze_url(url: str) -> Dict:
    reasons, risk = [], 0
    has_scheme = bool(re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I))
    candidate = url if has_scheme else "http://" + url
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        host = ""
    if not host:
        return {"value": url, "type": "url", "verdict": "Invalid", "risk_score": 0,
                "reasons": ["Could not parse a host name from this URL"], "details": {}}

    details = {"domain": host, "scheme": parts.scheme if has_scheme else "unspecified"}
    try:
        ipaddress.ip_address(host.strip("[]"))
        reasons.append("URL points at a raw IP address instead of a domain name")
        risk += 25
    except ValueError:
        pass

    if has_scheme and parts.scheme == "http":
        reasons.append("Unencrypted HTTP link")
        risk += 5
    if parts.username or "@" in (parts.netloc or ""):
        reasons.append("Contains user-info before '@' — a classic trick to disguise the real host")
        risk += 30
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("Punycode (internationalised) domain — check for look-alike characters")
        risk += 25

    target = _looks_like_typosquat(host)
    if target:
        reasons.append(f"Domain closely resembles '{target}' (possible typosquat)")
        risk += 40
    if host.endswith(SUSPICIOUS_TLDS):
        reasons.append("Uses a TLD commonly abused for phishing/malware")
        risk += 15
    if re.search(r"[a-z]+\d[a-z]*\.", host):
        reasons.append("Domain contains digit-for-letter substitution (e.g. '1' for 'l')")
        risk += 20
    if host in URL_SHORTENERS:
        reasons.append("URL shortener hides the final destination")
        risk += 15
    lowered = url.lower()
    if any(w in lowered for w in CRED_WORDS):
        reasons.append("Uses credential-harvesting language (login / verify / account…)")
        risk += 15
    if host.count(".") >= 4:
        reasons.append("Deeply nested sub-domains")
        risk += 10
    if len(host) > 30:
        reasons.append("Unusually long domain name")
        risk += 5

    if not reasons:
        reasons.append("No known indicators matched; treat as unverified rather than confirmed-safe")
        risk = 5
    risk = min(risk, 100)
    return {"value": url, "type": "url", "verdict": _verdict(risk), "risk_score": risk,
            "reasons": reasons, "details": details}


def analyze_ip(value: str) -> Dict:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return {"value": value, "type": "ip", "verdict": "Invalid", "risk_score": 0,
                "reasons": ["Not a valid IPv4 or IPv6 address"], "details": {}}

    reasons, details = [], {"version": f"IPv{ip.version}"}
    known = KNOWN_MALICIOUS_IPS.get(str(ip))
    if known:
        reasons.append(f"Matches known malicious IP intel: {known['threat']}")
        details.update(country=known["country"], previously_used_for=known["threat"])
        risk = 90
    elif ip.is_loopback:
        reasons.append("Loopback address — traffic never leaves the host")
        risk = 0
    elif ip.is_private or ip.is_link_local:
        reasons.append("Private / internal address range — not internet routable")
        risk = 0
    elif ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        reasons.append("Reserved / special-purpose address")
        risk = 0
    else:
        reasons.append("No match in local threat intel; treat as unverified rather than confirmed-safe")
        risk = 10

    verdict = "Known Malicious" if risk >= 70 else "Suspicious" if risk >= 30 else ("Internal" if risk == 0 else "Low Risk")
    return {"value": str(ip), "type": "ip", "verdict": verdict, "risk_score": risk, "reasons": reasons, "details": details}


def analyze_hash(value: str) -> Dict:
    h = value.lower().strip()
    if not _HASH_RE.match(h):
        # Strict validation also stops path tricks ("../") reaching the VT URL.
        return {"value": value, "type": "hash", "verdict": "Invalid", "risk_score": 0,
                "reasons": ["Not a valid MD5, SHA-1 or SHA-256 hex digest"], "details": {}}

    reasons, risk = [], 0
    details = {"hash_type": {32: "MD5", 40: "SHA1", 64: "SHA256"}[len(h)]}
    known = KNOWN_MALICIOUS_HASHES.get(h)
    if known:
        reasons.append(f"Matches local intel table: {known}")
        risk = 85

    if VT_API_KEY:
        try:
            resp = httpx.get(
                f"https://www.virustotal.com/api/v3/files/{h}",
                headers={"x-apikey": VT_API_KEY},
                timeout=10,
                follow_redirects=False,
            )
            if resp.status_code == 200:
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                malicious = int(stats.get("malicious", 0))
                total = int(sum(v for v in stats.values() if isinstance(v, int)))
                details["virustotal"] = {"malicious": malicious, "total_engines": total}
                if malicious > 0:
                    reasons.append(f"VirusTotal: {malicious}/{total} engines flagged this hash as malicious")
                    risk = max(risk, min(95, 30 + malicious * 5))
                else:
                    reasons.append(f"VirusTotal: 0/{total} engines flagged this hash")
            elif resp.status_code == 404:
                reasons.append("VirusTotal has never seen this hash")
        except Exception:
            log.warning("VirusTotal lookup failed", exc_info=True)
            reasons.append("Live threat-intel lookup unavailable; local intel only")

    if not reasons:
        reasons.append("No match in threat intel; treat as unverified rather than confirmed-safe")
        risk = 10
    risk = min(risk, 100)
    verdict = "Malicious" if risk >= 70 else "Suspicious" if risk >= 30 else "Unknown / Unverified"
    return {"value": h, "type": "hash", "verdict": verdict, "risk_score": risk, "reasons": reasons, "details": details}



# BLINDINGCAN (Lazarus, Gen Digital Dec 2026) file/path indicators.
BLINDINGCAN_PATHS = (
    ("\\openai\\wininet.dll", "BLINDINGCAN DLL sideloading loader in fake OpenAI folder"),
    ("\\dnscache\\sspicli.dll", "BLINDINGCAN DLL sideloading loader in fake DnsCache folder"),
    ("\\line\\sspicli.dll", "BLINDINGCAN DLL sideloading loader in fake LINE folder"),
    ("wkspbroker.exe", "BLINDINGCAN sideloading host executable"),
    ("appvshnotify.exe", "BLINDINGCAN sideloading host executable (in AppData)"),
    ("chromelevator", "ChromElevator browser App-Bound Encryption stealer"),
    ("wmdmpmsp", "BLINDINGCAN svchost service name"),
)

def analyze_file(value: str) -> Dict:
    v = value.strip()
    low = v.lower().replace("/", "\\")
    reasons, risk = [], 0
    for needle, label in BLINDINGCAN_PATHS:
        if needle in low:
            reasons.append(f"Matches BLINDINGCAN indicator: {label}")
            risk = 95
    if ("npu.dll" in low or "mscoree.dll" in low) and "intel" in low:
        reasons.append("Matches BLINDINGCAN keylogger plugin path (Intel folder)")
        risk = max(risk, 90)
    if re.search(r"abk_[^\s]*\.txt", low):
        reasons.append("Matches BLINDINGCAN App-Bound key tool output file (abk_*.txt)")
        risk = max(risk, 90)
    if not reasons:
        reasons.append("No match in local threat intel; treat as unverified rather than confirmed-safe")
        risk = 10
    verdict = "Known Malicious" if risk >= 70 else "Unknown / Unverified"
    return {"value": v, "type": "file", "verdict": verdict, "risk_score": risk,
            "reasons": reasons, "details": {"family": "BLINDINGCAN (Lazarus)" if risk >= 70 else "unknown"}}


def analyze(value: str, ioc_type: str) -> Dict:
    if ioc_type == "ip":
        return analyze_ip(value)
    if ioc_type == "url":
        return analyze_url(value)
    if ioc_type == "hash":
        return analyze_hash(value)
    if ioc_type == "file":
        return analyze_file(value)
    raise ValueError("Unknown IOC type")
