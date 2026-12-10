import os
import json
import httpx
from typing import List, Optional

from . import mitre

GROQ_API_KEY = os.getenv("GROQ_API_KEY")
COARENA_API_KEY = os.getenv("COARENA_API_KEY")

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
COARENA_API_URL = "https://coarena.ai/api/v1/chat/completions"


def _provider():
    """Choose the AI provider. Coarena takes priority if its key is set,
    otherwise Groq is used. Returns (api_key, api_url, model)."""
    if COARENA_API_KEY:
        return (
            COARENA_API_KEY,
            COARENA_API_URL,
            os.getenv("DEFYNEX_MODEL", "claude-fable-5"),
        )
    if GROQ_API_KEY:
        return (
            GROQ_API_KEY,
            GROQ_API_URL,
            os.getenv("DEFYNEX_MODEL", "llama-3.3-70b-versatile"),
        )
    return None, None, None


def _call_llm(system: str, user_message: str, max_tokens: int = 800) -> Optional[str]:
    api_key, api_url, model = _provider()
    if not api_key:
        return None
    try:
        resp = httpx.post(
            api_url,
            headers={
                "Authorization": f"Bearer {api_key}",
                "content-type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": max_tokens,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user_message},
                ],
            },
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"].strip() or None
    except Exception:
        return None


ANALYST_SYSTEM_PROMPT = (
    "You are a senior SOC (Security Operations Center) analyst assistant. "
    "You explain security alerts to junior analysts clearly, correlate "
    "timeline events, reference MITRE ATT&CK techniques by ID and name, and "
    "give concrete, prioritized remediation steps. Be precise and concise; "
    "never invent facts not present in the provided event data."
)


def explain_alert(alert, events: List, mitre_info: List[dict]) -> str:
    event_lines = "\n".join(
        f"- {e.timestamp}: [{e.event_type}] {e.detail}" for e in events
    )
    technique_lines = "\n".join(f"- {t['id']} {t['name']} ({t['tactic']})" for t in mitre_info)

    prompt = (
        f"Alert: {alert.title}\nSeverity: {alert.severity}\nHost: {alert.host}\n"
        f"User: {alert.user}\n\nTimeline:\n{event_lines}\n\n"
        f"Mapped MITRE ATT&CK techniques:\n{technique_lines}\n\n"
        "In 3-5 sentences, explain what happened, why it's concerning, and "
        "what an analyst should check or do next."
    )

    llm_result = _call_llm(ANALYST_SYSTEM_PROMPT, prompt, max_tokens=500)
    if llm_result:
        return llm_result

    # --- offline fallback: deterministic template explanation ---
    technique_names = ", ".join(f"{t['id']} ({t['name']})" for t in mitre_info) or "no mapped techniques"
    return (
        f"This alert was triggered by {len(events)} correlated event(s) on host "
        f"{alert.host or 'an unknown host'}, escalating to {alert.severity} severity. "
        f"The activity maps to {technique_names}. The sequence — "
        f"{events[0].event_type.replace('_', ' ') if events else 'unknown'} through "
        f"{events[-1].event_type.replace('_', ' ') if events else 'unknown'} — is "
        "consistent with an attacker progressing through their objectives rather "
        "than benign user activity. Recommended next step: isolate the affected "
        "host, review parent process ancestry for the flagged executions, and "
        "confirm whether the associated user account shows any other anomalous "
        "logons in the same window."
    )


def chat(message: str, alert=None, events: Optional[List] = None, mitre_info: Optional[List[dict]] = None) -> str:
    context = ""
    if alert:
        event_lines = "\n".join(f"- {e.timestamp}: [{e.event_type}] {e.detail}" for e in (events or []))
        technique_lines = "\n".join(f"- {t['id']} {t['name']}" for t in (mitre_info or []))
        context = (
            f"\n\nContext — the analyst is currently looking at this alert:\n"
            f"Title: {alert.title}\nSeverity: {alert.severity}\nHost: {alert.host}\n"
            f"Timeline:\n{event_lines}\nMITRE techniques:\n{technique_lines}\n"
        )

    llm_result = _call_llm(ANALYST_SYSTEM_PROMPT, message + context, max_tokens=600)
    if llm_result:
        return llm_result

    if alert:
        return (
            f"Based on the timeline for '{alert.title}', the activity on {alert.host} "
            f"was classified {alert.severity} severity. Its MITRE techniques "
            f"({alert.mitre_techniques or 'none mapped'}) indicate the attacker's likely "
            "tactic. I can't reach the live AI model right now (no API key configured), "
            "so this is a template response — set GROQ_API_KEY or COARENA_API_KEY to enable full "
            "natural-language Q&A over this incident."
        )
    return (
        "I can't reach the live AI model right now (no API key configured). "
        "Set GROQ_API_KEY or COARENA_API_KEY in the backend environment to enable full chat."
    )


def generate_report(alert, events: List, mitre_info: List[dict], ioc_findings: Optional[List[dict]] = None) -> dict:
    event_lines = "\n".join(f"- {e.timestamp}: [{e.event_type}] {e.detail}" for e in events)
    technique_lines = "\n".join(f"- {t['id']} {t['name']} ({t['tactic']})" for t in mitre_info)

    prompt = (
        f"Write an incident report for the following alert. Return ONLY JSON with keys "
        f"executive_summary, root_cause, affected_systems (array), indicators_of_compromise (array), "
        f"recommendations (array). No markdown, no extra text.\n\n"
        f"Alert: {alert.title}\nSeverity: {alert.severity}\nHost: {alert.host}\nUser: {alert.user}\n"
        f"Timeline:\n{event_lines}\nMITRE techniques:\n{technique_lines}"
    )
    llm_result = _call_llm(ANALYST_SYSTEM_PROMPT, prompt, max_tokens=900)
    if llm_result:
        try:
            cleaned = llm_result.replace("```json", "").replace("```", "").strip()
            return json.loads(cleaned)
        except Exception:
            pass  # fall through to template

    return {
        "executive_summary": (
            f"On host {alert.host}, {len(events)} correlated events triggered a "
            f"{alert.severity}-severity alert ('{alert.title}'). The activity maps to "
            f"{len(mitre_info)} MITRE ATT&CK technique(s) and is assessed as requiring "
            "analyst review and containment."
        ),
        "root_cause": (
            f"Initial event: {events[0].detail if events else 'unknown'}. This is the earliest "
            "correlated indicator in the timeline and the most likely entry point."
        ),
        "affected_systems": [alert.host] if alert.host else [],
        "indicators_of_compromise": [e.detail for e in events[:5]],
        "recommendations": [
            "Isolate the affected host from the network pending investigation.",
            "Reset credentials for any user accounts involved in the timeline.",
            "Review EDR/AV logs for the same technique IDs across other hosts.",
            "Validate detection rules fired correctly and tune for false positive rate.",
        ],
    }