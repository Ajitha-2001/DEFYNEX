import os
import re
import difflib
import httpx
from typing import Dict

VT_API_KEY = os.getenv("VT_API_KEY", "")

# Small mock "known malicious" intel table — stand-in for a real feed
# (AlienVault OTX, AbuseIPDB, VirusTotal, etc.) in a production build.
KNOWN_MALICIOUS_IPS = {
    "185.201.10.50": {"country": "Russia", "threat": "Botnet, Credential Theft"},
    "45.155.205.233": {"country": "Netherlands", "threat": "C2 Infrastructure"},
}

KNOWN_MALICIOUS_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f": "EICAR test file",
    "5f4dcc3b5aa765d61d8327deb882cf99": "Common weak-password hash (not malware, flagged for hygiene)",
}

BRAND_KEYWORDS = ["paypal", "google", "microsoft", "apple", "amazon", "bankofamerica", "chase", "netflix"]
SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".zip", ".rest", ".gq", ".tk", ".loan"]


_LEET_TABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


def _looks_like_typosquat(domain: str) -> str | None:
    # Look at every hyphen/dot-separated token in the domain (not just the
    # whole label), and normalize common digit-for-letter substitutions
    # (paypa1 -> paypal) before comparing against known brand names.
    core = domain.split(".")[0].lower()
    tokens = [t for t in re.split(r"[^a-z0-9]+", core) if t]
    for token in tokens:
        normalized = token.translate(_LEET_TABLE)
        for brand in BRAND_KEYWORDS:
            if normalized == brand and token != brand:
                return brand
            ratio = difflib.SequenceMatcher(None, normalized, brand).ratio()
            if ratio > 0.8 and normalized != brand:
                return brand
    return None


def analyze_url(url: str) -> Dict:
    reasons = []
    risk = 0
    m = re.search(r"https?://([^/]+)", url)
    domain = m.group(1) if m else url

    typosquat_target = _looks_like_typosquat(domain)
    if typosquat_target:
        reasons.append(f"Domain closely resembles '{typosquat_target}' (possible typosquat)")
        risk += 40

    if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        reasons.append("Uses a TLD commonly abused for phishing/malware")
        risk += 15

    if re.search(r"\d", domain.replace(".", "")):
        # digits standing in for letters, e.g. paypa1
        if re.search(r"[a-z]+\d[a-z]*\.", domain.lower()):
            reasons.append("Domain contains digit-for-letter substitution (e.g. '1' for 'l')")
            risk += 20

    if "login" in url.lower() or "secure" in url.lower() or "verify" in url.lower():
        reasons.append("URL path uses credential-harvesting language (login/secure/verify)")
        risk += 15

    if len(domain) > 30:
        reasons.append("Unusually long domain name")
        risk += 5

    if not reasons:
        reasons.append("No known indicators matched; treat as unverified rather than confirmed-safe")
        risk = 5

    risk = min(risk, 100)
    verdict = "High Risk" if risk >= 50 else "Suspicious" if risk >= 20 else "Low Risk"

    return {
        "value": url,
        "type": "url",
        "verdict": verdict,
        "risk_score": risk,
        "reasons": reasons,
        "details": {"domain": domain},
    }


def analyze_ip(ip: str) -> Dict:
    reasons = []
    risk = 0
    details = {}

    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
        return {
            "value": ip, "type": "ip", "verdict": "Invalid", "risk_score": 0,
            "reasons": ["Not a valid IPv4 address"], "details": {},
        }

    known = KNOWN_MALICIOUS_IPS.get(ip)
    if known:
        reasons.append(f"Matches known malicious IP intel: {known['threat']}")
        details["country"] = known["country"]
        details["previously_used_for"] = known["threat"]
        risk = 90
    else:
        octets = [int(o) for o in ip.split(".")]
        if octets[0] in (10,) or (octets[0] == 172 and 16 <= octets[1] <= 31) or (octets[0] == 192 and octets[1] == 168):
            reasons.append("Private/internal IP range — not internet routable")
            risk = 0
        else:
            reasons.append("No match in local threat intel table; treat as unverified rather than confirmed-safe")
            risk = 10

    risk = min(risk, 100)
    verdict = "Known Malicious" if risk >= 70 else "Suspicious" if risk >= 30 else ("Internal" if risk == 0 else "Low Risk")

    return {"value": ip, "type": "ip", "verdict": verdict, "risk_score": risk, "reasons": reasons, "details": details}


def analyze_hash(file_hash: str) -> Dict:
    file_hash_lower = file_hash.lower().strip()
    reasons = []
    risk = 0
    details = {"hash_type": {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(len(file_hash_lower), "Unknown")}

    known = KNOWN_MALICIOUS_HASHES.get(file_hash_lower)
    if known:
        reasons.append(f"Matches local intel table: {known}")
        risk = 85

    if VT_API_KEY:
        try:
            resp = httpx.get(
                f"https://www.virustotal.com/api/v3/files/{file_hash_lower}",
                headers={"x-apikey": VT_API_KEY},
                timeout=10,
            )
            if resp.status_code == 200:
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                malicious = stats.get("malicious", 0)
                total = sum(stats.values())
                details["virustotal"] = {"malicious": malicious, "total_engines": total}
                if malicious > 0:
                    reasons.append(f"VirusTotal: {malicious}/{total} engines flagged this hash as malicious")
                    risk = max(risk, min(95, 30 + malicious * 5))
        except Exception:
            reasons.append("VirusTotal lookup failed or timed out; falling back to local intel only")

    if not reasons:
        reasons.append("No match in local intel table (and no VT_API_KEY configured for live lookup)")
        risk = 10

    risk = min(risk, 100)
    verdict = "Malicious" if risk >= 70 else "Suspicious" if risk >= 30 else "Unknown / Unverified"

    return {"value": file_hash, "type": "hash", "verdict": verdict, "risk_score": risk, "reasons": reasons, "details": details}


def analyze(value: str, ioc_type: str) -> Dict:
    if ioc_type == "ip":
        return analyze_ip(value)
    if ioc_type == "url":
        return analyze_url(value)
    if ioc_type == "hash":
        return analyze_hash(value)
    raise ValueError(f"Unknown IOC type: {ioc_type}")
