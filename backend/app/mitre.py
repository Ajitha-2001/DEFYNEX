

TECHNIQUES = {
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "T1059.001": {"name": "PowerShell", "tactic": "Execution"},
    "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access"},
    "T1562": {"name": "Impair Defenses", "tactic": "Defense Evasion"},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1078": {"name": "Valid Accounts", "tactic": "Defense Evasion"},
    "T1566": {"name": "Phishing", "tactic": "Initial Access"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control"},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact"},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "Persistence"},
    "T1574.002": {"name": "DLL Side-Loading", "tactic": "Defense Evasion"},
    "T1056.001": {"name": "Keylogging", "tactic": "Collection"},
    "T1115": {"name": "Clipboard Data", "tactic": "Collection"},
    "T1555.003": {"name": "Credentials from Web Browsers", "tactic": "Credential Access"},
    "T1543.003": {"name": "Windows Service", "tactic": "Persistence"},
    "T1112": {"name": "Modify Registry", "tactic": "Defense Evasion"},
}

# event_type substrings (lowercase) -> technique IDs.
# This is the rule engine that turns parsed log rows into ATT&CK tags.
EVENT_TYPE_TO_TECHNIQUES = {
    "powershell_encoded": ["T1059.001", "T1059"],
    "powershell": ["T1059.001"],
    "failed_logon": ["T1110"],
    "successful_logon_after_failures": ["T1078", "T1110"],
    "registry_modified": ["T1112"],
    "outbound_connection": ["T1071"],
    "credential_dump": ["T1003"],
    "file_download": ["T1105"],
    "defender_disabled": ["T1562"],
    "phishing_email": ["T1566"],
    "ransomware_activity": ["T1486"],
    "autorun_created": ["T1547"],
    "blindingcan_service": ["T1543.003", "T1566"],
    "dll_sideloading": ["T1574.002"],
    "browser_credential_theft": ["T1555.003"],
    "keylogger_plugin": ["T1056.001", "T1115"],
}


def techniques_for_event_type(event_type: str) -> list[str]:
    return EVENT_TYPE_TO_TECHNIQUES.get(event_type, [])


def enrich(technique_ids: list[str]) -> list[dict]:
    seen = []
    for tid in technique_ids:
        if tid in seen:
            continue
        seen.append(tid)
    return [
        {"id": tid, **TECHNIQUES.get(tid, {"name": "Unknown", "tactic": "Unknown"})}
        for tid in seen
    ]
