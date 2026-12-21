"""
MITRE ATT&CK helper for CyberThreatX.

Provides the ordered list of Enterprise tactics and a compact technique
catalogue (name + primary tactic) used to enrich alerts, build the ATT&CK
coverage matrix and correlate multi-stage activity.
"""

from typing import Dict, List, Optional, Tuple

# (slug, display name) in kill-chain order
TACTICS: List[Tuple[str, str]] = [
    ("reconnaissance", "Reconnaissance"),
    ("resource_development", "Resource Development"),
    ("initial_access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege_escalation", "Privilege Escalation"),
    ("defense_evasion", "Defense Evasion"),
    ("credential_access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral_movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command_and_control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]

TACTIC_NAMES: Dict[str, str] = dict(TACTICS)
TACTIC_ORDER: Dict[str, int] = {slug: i for i, (slug, _) in enumerate(TACTICS)}

# technique id -> (name, primary tactic slug)
TECHNIQUES: Dict[str, Tuple[str, str]] = {
    "T1003": ("OS Credential Dumping", "credential_access"),
    "T1003.001": ("LSASS Memory", "credential_access"),
    "T1003.002": ("Security Account Manager", "credential_access"),
    "T1003.003": ("NTDS", "credential_access"),
    "T1003.006": ("DCSync", "credential_access"),
    "T1011": ("Exfiltration Over Other Network Medium", "exfiltration"),
    "T1016": ("System Network Configuration Discovery", "discovery"),
    "T1018": ("Remote System Discovery", "discovery"),
    "T1021": ("Remote Services", "lateral_movement"),
    "T1021.001": ("Remote Desktop Protocol", "lateral_movement"),
    "T1021.002": ("SMB/Windows Admin Shares", "lateral_movement"),
    "T1021.006": ("Windows Remote Management", "lateral_movement"),
    "T1022": ("Data Encrypted", "exfiltration"),
    "T1027": ("Obfuscated Files or Information", "defense_evasion"),
    "T1033": ("System Owner/User Discovery", "discovery"),
    "T1036": ("Masquerading", "defense_evasion"),
    "T1041": ("Exfiltration Over C2 Channel", "exfiltration"),
    "T1043": ("Commonly Used Port", "command_and_control"),
    "T1046": ("Network Service Discovery", "discovery"),
    "T1047": ("Windows Management Instrumentation", "execution"),
    "T1048": ("Exfiltration Over Alternative Protocol", "exfiltration"),
    "T1049": ("System Network Connections Discovery", "discovery"),
    "T1053": ("Scheduled Task/Job", "execution"),
    "T1053.005": ("Scheduled Task", "execution"),
    "T1055": ("Process Injection", "defense_evasion"),
    "T1057": ("Process Discovery", "discovery"),
    "T1059": ("Command and Scripting Interpreter", "execution"),
    "T1059.001": ("PowerShell", "execution"),
    "T1059.003": ("Windows Command Shell", "execution"),
    "T1059.005": ("Visual Basic", "execution"),
    "T1059.007": ("JavaScript", "execution"),
    "T1068": ("Exploitation for Privilege Escalation", "privilege_escalation"),
    "T1069": ("Permission Groups Discovery", "discovery"),
    "T1070": ("Indicator Removal", "defense_evasion"),
    "T1070.001": ("Clear Windows Event Logs", "defense_evasion"),
    "T1071": ("Application Layer Protocol", "command_and_control"),
    "T1074": ("Data Staged", "collection"),
    "T1074.001": ("Local Data Staging", "collection"),
    "T1078": ("Valid Accounts", "initial_access"),
    "T1082": ("System Information Discovery", "discovery"),
    "T1083": ("File and Directory Discovery", "discovery"),
    "T1087": ("Account Discovery", "discovery"),
    "T1090": ("Proxy", "command_and_control"),
    "T1095": ("Non-Application Layer Protocol", "command_and_control"),
    "T1098": ("Account Manipulation", "persistence"),
    "T1105": ("Ingress Tool Transfer", "command_and_control"),
    "T1110": ("Brute Force", "credential_access"),
    "T1112": ("Modify Registry", "defense_evasion"),
    "T1113": ("Screen Capture", "collection"),
    "T1119": ("Automated Collection", "collection"),
    "T1127": ("Trusted Developer Utilities Proxy Execution", "defense_evasion"),
    "T1133": ("External Remote Services", "initial_access"),
    "T1135": ("Network Share Discovery", "discovery"),
    "T1140": ("Deobfuscate/Decode Files or Information", "defense_evasion"),
    "T1190": ("Exploit Public-Facing Application", "initial_access"),
    "T1197": ("BITS Jobs", "defense_evasion"),
    "T1203": ("Exploitation for Client Execution", "execution"),
    "T1204": ("User Execution", "execution"),
    "T1210": ("Exploitation of Remote Services", "lateral_movement"),
    "T1218": ("System Binary Proxy Execution", "defense_evasion"),
    "T1218.005": ("Mshta", "defense_evasion"),
    "T1218.007": ("Msiexec", "defense_evasion"),
    "T1218.010": ("Regsvr32", "defense_evasion"),
    "T1218.011": ("Rundll32", "defense_evasion"),
    "T1219": ("Remote Access Software", "command_and_control"),
    "T1486": ("Data Encrypted for Impact", "impact"),
    "T1490": ("Inhibit System Recovery", "impact"),
    "T1543": ("Create or Modify System Process", "persistence"),
    "T1543.003": ("Windows Service", "persistence"),
    "T1546": ("Event Triggered Execution", "persistence"),
    "T1546.003": ("WMI Event Subscription", "persistence"),
    "T1547": ("Boot or Logon Autostart Execution", "persistence"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "persistence"),
    "T1548": ("Abuse Elevation Control Mechanism", "privilege_escalation"),
    "T1548.002": ("Bypass User Account Control", "privilege_escalation"),
    "T1550": ("Use Alternate Authentication Material", "lateral_movement"),
    "T1555": ("Credentials from Password Stores", "credential_access"),
    "T1558": ("Steal or Forge Kerberos Tickets", "credential_access"),
    "T1560": ("Archive Collected Data", "collection"),
    "T1560.001": ("Archive via Utility", "collection"),
    "T1562": ("Impair Defenses", "defense_evasion"),
    "T1562.001": ("Disable or Modify Tools", "defense_evasion"),
    "T1562.004": ("Disable or Modify System Firewall", "defense_evasion"),
    "T1569": ("System Services", "execution"),
    "T1569.002": ("Service Execution", "execution"),
    "T1570": ("Lateral Tool Transfer", "lateral_movement"),
    "T1571": ("Non-Standard Port", "command_and_control"),
    "T1572": ("Protocol Tunneling", "command_and_control"),
    "T1574": ("Hijack Execution Flow", "persistence"),
}


def technique_info(technique: str) -> Dict[str, Optional[str]]:
    """Return name / tactic info for a technique ID (sub-techniques fall back to parent)."""
    tid = (technique or "").strip().upper()
    info = TECHNIQUES.get(tid)
    if not info and "." in tid:
        parent = TECHNIQUES.get(tid.split(".")[0])
        if parent:
            info = parent
    if not info:
        return {"id": tid, "name": None, "tactic": None, "tactic_name": None}
    return {"id": tid, "name": info[0], "tactic": info[1], "tactic_name": TACTIC_NAMES.get(info[1])}


def tactic_for(technique: str) -> Optional[str]:
    """Return the tactic slug for a technique ID, or None when unknown."""
    return technique_info(technique)["tactic"]


def attack_url(technique: str) -> str:
    """Return the MITRE ATT&CK web URL for a technique or sub-technique."""
    tid = (technique or "").strip().upper()
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def tactic_label(slug: Optional[str]) -> str:
    """Return the human-readable tactic name for a slug."""
    if not slug:
        return "Unclassified"
    return TACTIC_NAMES.get(slug, slug.replace("_", " ").title())
