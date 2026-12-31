from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "hbac":        "HBAC Access Control",
    "sudo":        "Centralised sudo Rules",
    "pwpolicy":    "Kerberos / LDAP Password Policy",
    "ipaconfig":   "Global IPA Configuration (ipa config)",
    "users":       "Users, Admins & 2FA",
    "services":    "Kerberos Services & Delegation",
    "ds":          "389 Directory Server (cn=config)",
    "dstls":       "389-DS Transport Security",
    "replication": "Replication Agreements",
    "dogtag":      "Dogtag CA (CS.cfg)",
    "profiles":    "Certificate Profiles",
    "httpd":       "httpd IPA / CA Proxy TLS",
    "session":     "Web UI Sessions & IPA API",
    "dns":         "Integrated DNS",
    "perms":       "CA / Key / Secret File Permissions",
    "parser":      "Inputs & Coverage",
}

# Input kinds understood by the auditor (key → human description).
KINDS: Dict[str, str] = {
    "default_conf": "/etc/ipa/default.conf",
    "dse":          "/etc/dirsrv/slapd-*/dse.ldif",
    "config":       "ipa config-show --all",
    "pwpolicy":     "ipa pwpolicy-show / pwpolicy-find",
    "hbac":         "ipa hbacrule-find --all",
    "sudo":         "ipa sudorule-find --all",
    "users":        "ipa user-find --all",
    "services":     "ipa service-find --all",
    "dnszone":      "ipa dnszone-find --all",
    "cscfg":        "Dogtag CS.cfg",
    "profile":      "Dogtag profile *.cfg",
    "httpd":        "/etc/httpd/conf.d ipa.conf / ipa-pki-proxy.conf / nss.conf / ssl.conf",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
