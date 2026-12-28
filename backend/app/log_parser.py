
import json
import re
from datetime import datetime, timezone
from typing import Any, List, Dict
from sqlalchemy.orm import Session

from . import models, mitre


def _s(value: Any, limit: int, default: str = "") -> str:
    """Coerce an untrusted log field to a bounded, printable string."""
    if value is None:
        return default
    if not isinstance(value, str):
        value = str(value) if isinstance(value, (int, float, bool)) else json.dumps(value)[:limit]
    value = "".join(ch for ch in value if ch.isprintable() or ch in "\t")
    return value[:limit] or default


def _clean(raw: Dict) -> Dict:
    return {
        "timestamp": _s(raw.get("timestamp"), 40),
        "host": _s(raw.get("host"), 255, "UNKNOWN-HOST"),
        "user": _s(raw.get("user"), 255) or None,
        "source": _s(raw.get("source"), 120, "Sysmon/Windows Event Log"),
        "event_id": _s(raw.get("event_id"), 16),
        "message": _s(raw.get("message"), 4000),
        "preceded_by_failures": bool(raw.get("preceded_by_failures")),
    }


def _parse_ts(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except Exception:
        return models.utcnow()

# Windows Event IDs / Sysmon Event IDs covered by the detection rule set.
SUSPICIOUS_LOGON_FAILURE = "4625"
SUSPICIOUS_LOGON_SUCCESS = "4624"
SYSMON_PROCESS_CREATE = "1"
SYSMON_NETWORK_CONNECT = "3"
SYSMON_REGISTRY_SET = "13"


def load_jsonl(path: str) -> List[Dict]:
    events = []
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            events.append(json.loads(line))
    return events


def _classify(raw: Dict) -> str:
    """Map a raw log row to an internal event_type used by the MITRE rule table."""
    event_id = str(raw.get("event_id", ""))
    msg = (raw.get("message", "") or "").lower()


    # --- BLINDINGCAN (Lazarus / Operation Dream Job, Gen Digital Dec 2026) ---
    if "wmdmpmsp" in msg or ("svchost" in msg and "netsvcs" in msg and event_id in ("7045", "1")):
        return "blindingcan_service"
    if ("wininet.dll" in msg or "sspicli.dll" in msg) and any(
        f in msg for f in ("\\openai\\", "\\dnscache\\", "\\line\\", "appdata\\local")
    ):
        return "dll_sideloading"
    if "chromelevator" in msg or "app_bound_encrypted_key" in msg or (
        "local state" in msg and ("chrome" in msg or "edge" in msg)
    ):
        return "browser_credential_theft"
    if ("npu.dll" in msg or "mscoree.dll" in msg) and "intel" in msg:
        return "keylogger_plugin"
    if re.search(r"abk_[^\s]*\.txt", msg):
        return "browser_credential_theft"
    if "clipboard" in msg and ("keylog" in msg or "plugin" in msg or "capture" in msg):
        return "keylogger_plugin"

    if event_id == SUSPICIOUS_LOGON_FAILURE:
        return "failed_logon"
    if event_id == SUSPICIOUS_LOGON_SUCCESS and raw.get("preceded_by_failures"):
        return "successful_logon_after_failures"
    if event_id == SYSMON_PROCESS_CREATE and "powershell" in msg and ("-enc" in msg or "encodedcommand" in msg):
        return "powershell_encoded"
    # Specific behaviours first, generic PowerShell last, so e.g. a
    # PowerShell line that runs certutil is still tagged as a download.
    if event_id == SYSMON_PROCESS_CREATE and ("mimikatz" in msg or "lsass" in msg):
        return "credential_dump"
    if event_id == SYSMON_PROCESS_CREATE and "certutil" in msg and "http" in msg:
        return "file_download"
    if event_id == SYSMON_PROCESS_CREATE and "powershell" in msg:
        return "powershell"
    if event_id == SYSMON_REGISTRY_SET and ("run" in msg or "autostart" in msg):
        return "autorun_created"
    if event_id == SYSMON_REGISTRY_SET:
        return "registry_modified"
    if event_id == SYSMON_NETWORK_CONNECT:
        return "outbound_connection"
    if "defender" in msg and ("disabled" in msg or "stopped" in msg):
        return "defender_disabled"
    if "ransom" in msg or ("encrypted" in msg and "files" in msg):
        return "ransomware_activity"
    if "phishing" in msg or ("attachment" in msg and "invoice" in msg):
        return "phishing_email"
    return "other"


SEVERITY_BY_EVENT_TYPE = {
    "blindingcan_service": "Critical",
    "browser_credential_theft": "Critical",
    "dll_sideloading": "Critical",
    "keylogger_plugin": "Critical",
    "credential_dump": "Critical",
    "ransomware_activity": "Critical",
    "defender_disabled": "Critical",
    "powershell_encoded": "Medium",
    "file_download": "Medium",
    "successful_logon_after_failures": "Medium",
    "outbound_connection": "Medium",
    "autorun_created": "Medium",
    "phishing_email": "Medium",
    "failed_logon": "Low",
    "registry_modified": "Low",
    "powershell": "Low",
    "other": "Low",
}

TITLE_BY_EVENT_TYPE = {
    "blindingcan_service": "BLINDINGCAN Backdoor Service (Lazarus)",
    "browser_credential_theft": "Browser Password Theft - App-Bound Encryption Bypass",
    "dll_sideloading": "DLL Sideloading in Fake App Folder",
    "keylogger_plugin": "Keylogger / Clipboard Capture Plugin",
    "credential_dump": "Credential Dumping Attempt",
    "ransomware_activity": "Ransomware Activity Detected",
    "defender_disabled": "Security Controls Disabled",
    "powershell_encoded": "Suspicious Encoded PowerShell Execution",
    "file_download": "Payload Download via LOLBin",
    "successful_logon_after_failures": "Successful Logon After Repeated Failures",
    "outbound_connection": "Suspicious Outbound Connection",
    "autorun_created": "Persistence via Autostart Registry Key",
    "phishing_email": "Phishing Email Delivered",
    "failed_logon": "Repeated Failed Logon Attempts (Possible Brute Force)",
    "registry_modified": "Unusual Registry Modification",
    "powershell": "PowerShell Execution",
}


def ingest_and_detect(db: Session, raw_events: List[Dict], owner: str | None = None) -> List[models.Alert]:
    """
    Group raw events by host, classify them, and roll up any host that hits
    at least one non-trivial event_type into a single Alert with a full
    timeline. Returns the alerts created.
    """
    by_host: Dict[str, List[Dict]] = {}
    for raw in (_clean(r) for r in raw_events):
        host = raw["host"]
        by_host.setdefault(host, []).append(raw)

    created_alerts = []

    for host, rows in by_host.items():
        rows.sort(key=lambda r: r.get("timestamp", ""))
        classified = [(_classify(r), r) for r in rows]
        interesting = [c for c in classified if c[0] != "other"]
        if not interesting:
            continue

        # severity = highest severity among this host's events
        severities = [SEVERITY_BY_EVENT_TYPE.get(t, "Low") for t, _ in interesting]
        rank = {"Critical": 3, "Medium": 2, "Low": 1}
        top_severity = max(severities, key=lambda s: rank[s])

        # title = the most severe / most specific event type seen
        top_type = max(interesting, key=lambda c: rank[SEVERITY_BY_EVENT_TYPE.get(c[0], "Low")])[0]
        title = TITLE_BY_EVENT_TYPE.get(top_type, "Suspicious Activity Detected")

        technique_ids: List[str] = []
        for etype, _ in interesting:
            technique_ids.extend(mitre.techniques_for_event_type(etype))
        technique_ids = list(dict.fromkeys(technique_ids))  # de-dupe, keep order

        first_row = rows[0]
        alert = models.Alert(
            title=f"{title} — {host}"[:300],
            severity=top_severity,
            status="Open",
            source=first_row.get("source", "Sysmon/Windows Event Log"),
            host=host,
            user=first_row.get("user"),
            description=f"{len(interesting)} correlated event(s) on {host} matched detection rules.",
            mitre_techniques=",".join(technique_ids),
            owner=owner,
        )
        db.add(alert)
        db.flush()  # get alert.id

        for etype, raw in classified:
            db.add(models.Event(
                alert_id=alert.id,
                timestamp=_parse_ts(raw["timestamp"]),
                event_type=etype,
                detail=raw.get("message", ""),
                host=host,
                user=raw.get("user"),
            ))

        created_alerts.append(alert)

    db.commit()
    for a in created_alerts:
        db.refresh(a)
    return created_alerts
