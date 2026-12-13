"""Command decoder: peels Base64 / PowerShell -EncodedCommand / hex / URL /
char-code / string-concatenation layers off an obfuscated command and flags
what the final script would do.

Nothing is ever executed. Decoding is bounded (layer count and output size)
so a hostile input (e.g. a gzip bomb) cannot exhaust memory.
"""

import base64
import binascii
import ipaddress
import re
import urllib.parse
import zlib
from typing import Dict, List, Optional, Tuple

from . import ioc

MAX_LAYERS = 6
MAX_OUT = 500_000

# (regex, title, points, MITRE id, MITRE name)
RULES = [
    (r"invoke-expression|\biex\b", "Runs a string as code (IEX)", 20, "T1059.001", "PowerShell"),
    (r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|invoke-restmethod|start-bitstransfer",
     "Downloads content from the internet", 25, "T1105", "Ingress Tool Transfer"),
    (r"-w(?:indowstyle)?\s+h(?:idden)?\b|-nop\b|-noprofile\b", "Hides the window / skips the PowerShell profile", 15, "T1564.003", "Hidden Window"),
    (r"-ep\s+bypass|-executionpolicy\s+bypass|set-executionpolicy\s+bypass", "Bypasses PowerShell execution policy", 12, "T1059.001", "PowerShell"),
    (r"frombase64string", "Decodes Base64 at runtime", 10, "T1027", "Obfuscated Files or Information"),
    (r"\[reflection\.assembly\]::load|assembly\.load\(|virtualalloc|createthread|writeprocessmemory|marshal\]::(?:copy|getdelegate)",
     "Loads or injects code in memory", 30, "T1055", "Process Injection"),
    (r"amsiutils|amsiinitfailed|amsi\.dll|amsiscanbuffer", "Tries to disable AMSI scanning", 35, "T1562.001", "Impair Defenses"),
    (r"set-mppreference|add-mppreference|disablerealtimemonitoring", "Changes Windows Defender settings", 35, "T1562.001", "Impair Defenses"),
    (r"mimikatz|sekurlsa|invoke-mimikatz|comsvcs\.dll.*minidump|procdump.*lsass|lsass\.exe", "Targets LSASS / credential dumping", 40, "T1003.001", "LSASS Memory"),
    (r"certutil.*-(?:urlcache|decode|f\b)", "Uses certutil to download or decode files", 30, "T1105", "Ingress Tool Transfer"),
    (r"bitsadmin.*/transfer", "Uses BITS to download files", 25, "T1197", "BITS Jobs"),
    (r"regsvr32.*(?:/i:|scrobj)|mshta\b|rundll32.*(?:javascript|http)", "Runs code through a signed Windows binary", 28, "T1218", "System Binary Proxy Execution"),
    (r"schtasks.*/create|new-scheduledtask", "Creates a scheduled task (persistence)", 20, "T1053.005", "Scheduled Task"),
    (r"reg(?:\.exe)?\s+add\s+.*\\(?:run|runonce)\b|currentversion\\run", "Adds a Run key (persistence)", 25, "T1547.001", "Registry Run Keys"),
    (r"new-service|\bsc(?:\.exe)?\s+create", "Installs a service (persistence)", 20, "T1543.003", "Windows Service"),
    (r"vssadmin.*delete\s+shadows|wmic.*shadowcopy.*delete|bcdedit.*recoveryenabled.*no|wbadmin\s+delete", "Deletes backups / shadow copies (ransomware behaviour)", 45, "T1490", "Inhibit System Recovery"),
    (r"net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators\s+\S+\s+/add", "Creates a local admin account", 30, "T1136.001", "Local Account"),
    (r"whoami\s*/(?:all|priv)|net\s+group.*domain\s+admins|nltest|systeminfo", "Reconnaissance of the host or domain", 10, "T1082", "System Information Discovery"),
    (r"invoke-command|enter-pssession|psexec|wmic.*/node", "Runs commands on other machines", 15, "T1021", "Remote Services"),
    (r"(?:curl|wget)\s+[^|;]*\|\s*(?:ba)?sh", "Downloads and pipes straight into a shell", 35, "T1105", "Ingress Tool Transfer"),
    (r"/dev/tcp/|\bnc(?:at)?\s+.*-e\s|bash\s+-i\s*>&", "Opens a reverse shell", 40, "T1059.004", "Unix Shell"),
    (r"chmod\s+\+x\s+/tmp|/tmp/\.\w+", "Makes a file in /tmp executable", 15, "T1222.002", "File Permissions"),
]
_COMPILED = [(re.compile(p, re.I | re.S), t, pts, mid, mname) for p, t, pts, mid, mname in RULES]

_PS_ENC = re.compile(r"(?i)(?:^|\s)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+(?:\"|')?([A-Za-z0-9+/=]{16,})")
_B64_CALL = re.compile(r"(?i)frombase64string\(\s*(?:\"|')([A-Za-z0-9+/=\s]{16,})(?:\"|')\s*\)")
_B64_ONLY = re.compile(r"^[A-Za-z0-9+/=\s]{20,}$")
_HEX_ONLY = re.compile(r"^(?:0x)?(?:[0-9a-fA-F]{2}[\s,:]*){8,}$")
_HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_CHARCODE = re.compile(r"(?i)\[char\]\s*\(?\s*(\d{2,3})\s*\)?")
_CONCAT = re.compile(r"""(['"])([^'"\n]*)\1\s*\+\s*(['"])([^'"\n]*)\3""")
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]{4,300}", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _texty(s: str) -> bool:
    if not s:
        return False
    ok = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
    return ok / len(s) > 0.92


def _bytes_to_text(b: bytes) -> Optional[str]:
    b = b[:MAX_OUT]
    if b[:2] == b"\x1f\x8b" or b[:1] == b"\x78":
        try:
            d = zlib.decompressobj(zlib.MAX_WBITS | 32)
            out = d.decompress(b, MAX_OUT)
            b = out
        except zlib.error:
            pass
    else:
        try:  # raw deflate (DeflateStream)
            d = zlib.decompressobj(-zlib.MAX_WBITS)
            out = d.decompress(b, MAX_OUT)
            if out and _texty(out.decode("utf-8", "replace")):
                b = out
        except zlib.error:
            pass
    if len(b) > 4 and b[1::2].count(0) > len(b) // 4:
        try:
            s = b.decode("utf-16-le")
            if _texty(s):
                return s
        except UnicodeDecodeError:
            pass
    s = b.decode("utf-8", "replace")
    return s if _texty(s) else None


def _b64(s: str) -> Optional[bytes]:
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def _peel(text: str) -> Optional[Tuple[str, str]]:
    """Remove one layer. Returns (kind, new_text) or None."""
    t = text.strip()
    m = _PS_ENC.search(t)
    if m:
        raw = _b64(m.group(1))
        out = _bytes_to_text(raw) if raw else None
        if out:
            return "PowerShell -EncodedCommand (Base64, UTF-16)", out
    m = _B64_CALL.search(t)
    if m:
        raw = _b64(m.group(1))
        out = _bytes_to_text(raw) if raw else None
        if out:
            return "FromBase64String payload" + (" (compressed)" if raw[:2] == b"\x1f\x8b" else ""), out
    if _B64_ONLY.match(t):
        raw = _b64(t)
        out = _bytes_to_text(raw) if raw else None
        if out and out != t:
            return "Base64", out
    if _HEX_ONLY.match(t):
        try:
            raw = bytes.fromhex(re.sub(r"0x|[\s,:]", "", t))
            out = _bytes_to_text(raw)
            if out:
                return "Hex", out
        except ValueError:
            pass
    if _HEX_ESC.search(t):
        out = re.sub(r"(?:\\x[0-9a-fA-F]{2})+", lambda mm: bytes.fromhex(mm.group(0).replace("\\x", "")).decode("latin-1"), t)
        if out != t:
            return "\\x hex escapes", out
    if len(re.findall(r"%[0-9A-Fa-f]{2}", t)) >= 3:
        out = urllib.parse.unquote(t)
        if out != t:
            return "URL encoding", out
    if len(_CHARCODE.findall(t)) >= 3:
        def seq(mm):
            return "'" + "".join(chr(int(n)) for n in _CHARCODE.findall(mm.group(0)) if 31 < int(n) < 127) + "'"
        out = re.sub(r"(?i)(?:\[char\]\s*\(?\s*\d{2,3}\s*\)?\s*\+?\s*){3,}", seq, t)
        if out != t:
            return "[char] code points", out
    if _CONCAT.search(t):
        out = t
        for _ in range(50):
            new = _CONCAT.sub(lambda mm: mm.group(1) + mm.group(2) + mm.group(4) + mm.group(1), out)
            if new == out:
                break
            out = new
        if out != t:
            return "String concatenation ('a'+'b')", out
    if len(re.findall(r"[A-Za-z]`[A-Za-z]", t)) >= 3:
        return "Backtick obfuscation", re.sub(r"`(?=[A-Za-z0-9])", "", t)
    if len(re.findall(r"[A-Za-z]\^[A-Za-z]", t)) >= 3:
        return "Caret obfuscation (cmd.exe)", re.sub(r"\^(?=[A-Za-z0-9])", "", t)
    return None


def decode(text: str) -> Dict:
    current = text.strip()
    layers: List[Dict] = []
    seen = {current}
    for _ in range(MAX_LAYERS):
        step = _peel(current)
        if not step:
            break
        kind, out = step
        out = out[:MAX_OUT].strip()
        if not out or out in seen:
            break
        layers.append({"kind": kind, "output": out[:4000]})
        seen.add(out)
        current = out

    everything = "\n".join([text] + [layer["output"] for layer in layers] + [current])
    findings, score, mitre_seen = [], 0, set()
    for rx, title, pts, mid, mname in _COMPILED:
        m = rx.search(everything)
        if m:
            findings.append({"title": title, "points": pts, "mitre": mid, "technique": mname,
                             "match": m.group(0)[:120]})
            score += pts
            mitre_seen.add(mid)
    if layers:
        score += min(len(layers), 3) * 6
        findings.append({"title": f"Hidden behind {len(layers)} layer(s) of encoding", "points": 6 * min(len(layers), 3),
                         "mitre": "T1027", "technique": "Obfuscated Files or Information", "match": layers[0]["kind"]})

    urls = list(dict.fromkeys(u.rstrip(".,;") for u in _URL_RE.findall(everything)))[:10]
    ips = []
    for ip in _IP_RE.findall(everything):
        try:
            if ipaddress.ip_address(ip).is_global and ip not in ips:
                ips.append(ip)
        except ValueError:
            continue
    ioc_rows = []
    for ip in ips[:8]:
        r = ioc.analyze_ip(ip)
        ioc_rows.append({"type": "ip", "value": ip, "verdict": r["verdict"], "risk_score": r["risk_score"]})
        if r["risk_score"] >= 70:
            score += 40
            findings.append({"title": f"Contacts known malicious IP {ip}", "points": 40, "mitre": "T1071",
                             "technique": "Application Layer Protocol", "match": ip})
    for u in urls[:5]:
        r = ioc.analyze_url(u)
        ioc_rows.append({"type": "url", "value": u[:200], "verdict": r["verdict"], "risk_score": r["risk_score"]})
        if r["risk_score"] >= 50:
            score += 10

    score = min(100, score)
    verdict = "Likely Malicious" if score >= 60 else "Suspicious" if score >= 25 else "No clear malicious behaviour"
    return {"verdict": verdict, "risk_score": score, "layers": layers, "final": current[:8000],
            "decoded": bool(layers), "findings": findings, "iocs": ioc_rows,
            "mitre": sorted(mitre_seen)}
