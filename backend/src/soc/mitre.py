"""A working subset of the MITRE ATT&CK catalogue plus keyword-based technique mapping.

In production you'd map with a trained classifier or the ATT&CK API; here it's a deterministic
keyword mapper so the offline eval is reproducible. The catalogue is real ATT&CK IDs/tactics.
"""

from __future__ import annotations

from soc.schemas import MitreTechnique

# (id, name, tactic, trigger keywords)
_CATALOG: list[tuple[str, str, str, tuple[str, ...]]] = [
    ("T1566", "Phishing", "Initial Access", ("phish", "malicious attachment", "credential harvest", "suspicious email", "spoofed")),
    ("T1204", "User Execution", "Execution", ("user opened", "double-click", "macro enabled", "opened attachment")),
    ("T1059", "Command and Scripting Interpreter", "Execution", ("powershell", "cmd.exe", "encoded command", "-enc", "wscript", "cscript")),
    ("T1110", "Brute Force", "Credential Access", ("brute force", "failed login", "password spray", "many failed", "authentication failures")),
    ("T1078", "Valid Accounts", "Defense Evasion", ("impossible travel", "unusual sign-in", "anomalous login", "valid account", "login from")),
    ("T1003", "OS Credential Dumping", "Credential Access", ("mimikatz", "lsass", "credential dump", "sekurlsa")),
    ("T1021", "Remote Services", "Lateral Movement", ("rdp", "lateral movement", "psexec", "smb connection", "remote desktop")),
    ("T1071", "Application Layer Protocol", "Command and Control", ("beacon", "command and control", "c2", "dns tunnel", "periodic callback")),
    ("T1105", "Ingress Tool Transfer", "Command and Control", ("downloaded", "curl ", "wget ", "tool transfer", "dropper")),
    ("T1053", "Scheduled Task/Job", "Persistence", ("scheduled task", "schtasks", "cron job", "persistence via task")),
    ("T1486", "Data Encrypted for Impact", "Impact", ("ransomware", "encrypt", "ransom note", "files encrypted")),
    ("T1490", "Inhibit System Recovery", "Impact", ("shadow copy", "vssadmin", "delete backup", "wbadmin")),
    ("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration", ("exfil", "large upload", "data transfer to", "data staged")),
    ("T1567", "Exfiltration to Cloud Storage", "Exfiltration", ("upload to", "mega.nz", "dropbox upload", "cloud storage exfil")),
]

_BY_ID = {row[0]: MitreTechnique(id=row[0], name=row[1], tactic=row[2]) for row in _CATALOG}


def map_techniques(text: str) -> list[MitreTechnique]:
    """Return the ATT&CK techniques whose trigger keywords appear in the text."""
    low = text.lower()
    hits: list[MitreTechnique] = []
    for tid, name, tactic, keywords in _CATALOG:
        if any(k in low for k in keywords):
            hits.append(MitreTechnique(id=tid, name=name, tactic=tactic))
    return hits


def technique(tid: str) -> MitreTechnique | None:
    return _BY_ID.get(tid)
