from __future__ import annotations

import re
from typing import Any, List, Optional, Set

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


_PRIV_GROUPS: Set[str] = {"admins", "trust admins", "editors", "ipaservers", "domain admins", "enterprise admins"}

_STRONG_AUTH_TYPES: Set[str] = {"otp", "radius", "idp", "passkey", "pkinit", "hardened"}

_STRONG_DS_SCHEMES: Set[str] = {"PBKDF2_SHA256", "PBKDF2-SHA256", "PBKDF2-SHA512", "PBKDF2-SHA1", "PBKDF2",
                                "ARGON2", "GOST_YESCRYPT", "CRYPT-YESCRYPT"}
_CLEAR_DS_SCHEMES: Set[str] = {"CLEAR", "NONE", "PLAIN"}

_STRONG_PROFILE_AUTH: Set[str] = {"racertauth", "agentcertauth", "sessionauthentication", "certusertokenauth"}

_SHELL_ESCAPE: Set[str] = {"bash", "sh", "zsh", "ksh", "csh", "tcsh", "dash", "fish", "vi", "vim", "nvim", "view",
                           "nano", "emacs", "ed", "less", "more", "man", "find", "awk", "gawk", "perl", "python",
                           "python2", "python3", "ruby", "lua", "php", "node", "env", "tee", "cp", "mv", "dd",
                           "tar", "zip", "rsync", "git", "nmap", "su", "sudo", "chmod", "chown", "crontab",
                           "systemd-run", "docker", "podman", "journalctl", "all"}

_WEAK_CIPHER_RE = re.compile(r"(rc4|(^|[^a-z0-9])des(?!_ede3)|3des|des_ede3|des-cbc3|desede|null|export|exp1024|"
                             r"exp-|anull|enull|md5|idea|seed|^low$|^exp$|^all$|^\+all$)", re.I)

_LEGACY_TLS: Set[str] = {"ssl2", "sslv2", "ssl3", "sslv3", "tls1", "tlsv1", "tls1.0", "tlsv1.0", "tls1.1",
                         "tlsv1.1", "tls10", "tls11"}

_SECRET_KEY_RE = re.compile(
    r"(?i)\b([\w.\-]*(?:password|passwd|pwd|secret|credentials|rootpw|token|pin)[\w.\-]*)(\s*(?:[:=]|::)\s*)(\S+)")
_NON_SECRET_KEY_RE = re.compile(
    r"(?i)(scheme|policy|syntax|check|expir|length|history|switch|class|min|max|fail|lockout|plugin|feature|"
    r"notif|file|type|auth$|enable|lifetime|interval|count|upgrade|sequence|repeat|path)")

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def scrub(text: Any) -> str:
    """Mask anything that looks like key=secret inside evidence strings."""
    s = "" if text is None else str(text)
    if CONFIG.get("show_secrets") or not s:
        return s
    def _m(m: "re.Match[str]") -> str:
        if _NON_SECRET_KEY_RE.search(m.group(1)) or "*" in m.group(3) or m.group(3).startswith("<"):
            return m.group(0)
        return m.group(1) + m.group(2) + mask_secret(m.group(3))
    return _SECRET_KEY_RE.sub(_m, s)

def tb(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    s = str(v if v is not None else "").strip().strip('"').lower()
    if s in ("true", "on", "yes", "1", "enabled", "enable", "y"):
        return True
    if s in ("false", "off", "no", "0", "disabled", "disable", "n"):
        return False
    return None

def to_int(v: Any) -> Optional[int]:
    m = re.match(r"^\s*(-?\d+)", str(v if v is not None else ""))
    return int(m.group(1)) if m else None

def split_vals(v: Any) -> List[str]:
    if v is None:
        return []
    return [x.strip() for x in re.split(r"[,;]\s*", str(v)) if x.strip()]

def duration_minutes(v: Any) -> Optional[float]:
    """'20 minutes', '8 hours', '1 day', '3600' (seconds) → minutes."""
    s = str(v or "").strip().lower()
    if not s:
        return None
    if re.fullmatch(r"\d+", s):
        return int(s) / 60.0
    total, found = 0.0, False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)\s*(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d)\b", s):
        found = True
        u = unit[0]
        total += float(num) * {"s": 1 / 60, "m": 1, "h": 60, "d": 1440}[u]
    return total if found else None
