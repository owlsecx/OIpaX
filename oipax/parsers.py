from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# PARSERS
# ═══════════════════════════════════════════════════════════════


_CLI_KV_RE = re.compile(r"^\s{0,10}([A-Za-z][A-Za-z0-9 _()/.,'&+-]{0,60}?):\s?(.*)$")
_CLI_SEP_RE = re.compile(r"^\s*(-{3,}|={3,})\s*$")
_CLI_SUMMARY_RE = re.compile(r"^\s*(\d+\s+[\w ()-]+?\s+matched|Number of entries returned\s+\d+)\s*$", re.I)

def norm_key(k: str) -> str:
    return re.sub(r"\s+", " ", k.strip().lower())

def parse_ipa_cli(text: str) -> List[Dict[str, Any]]:
    """Parse `ipa X-show/X-find [--all] [--raw]` output into a list of entries."""
    entries: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    last: Optional[str] = None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        st = line.strip()
        if not st or _CLI_SEP_RE.match(line) or _CLI_SUMMARY_RE.match(line) or st.startswith("#") or \
                st.startswith("$ ipa ") or st.startswith("[root@"):
            if cur is not None and not st.startswith("#"):
                entries.append(cur)
                cur, last = None, None
            continue
        m = _CLI_KV_RE.match(line)
        if m and not re.match(r"^[a-z]+://", st):
            k, v = norm_key(m.group(1)), m.group(2).strip()
            if cur is None:
                cur = {"_line": i, "_lines": {}}
            if k in cur and not k.startswith("_"):
                cur[k] = str(cur[k]) + ", " + v
            else:
                cur[k] = v
            cur["_lines"][k] = i
            last = k
        elif cur is not None and last and raw[:1].isspace():
            cur[last] = (str(cur[last]) + " " + st).strip()
    if cur is not None:
        entries.append(cur)
    return [e for e in entries if len(e) > 2]

def ev(e: Dict[str, Any], *names: str) -> Optional[str]:
    for n in names:
        k = norm_key(n)
        if k in e:
            return str(e[k])
    return None

def ev_line(e: Dict[str, Any], *names: str) -> int:
    for n in names:
        k = norm_key(n)
        if k in e.get("_lines", {}):
            return int(e["_lines"][k])
    return int(e.get("_line", 0))

def is_all(v: Optional[str]) -> bool:
    return (v or "").strip().lower() == "all"

def parse_ldif(text: str) -> List[Dict[str, Any]]:
    """Minimal RFC 2849 reader: folded lines, base64 values, comments."""
    logical: List[Tuple[int, str]] = []
    for i, raw in enumerate(text.splitlines(), 1):
        if raw.startswith(" ") and logical:
            ln, prev = logical[-1]
            logical[-1] = (ln, prev + raw[1:])
        else:
            logical.append((i, raw.rstrip("\r")))
    entries: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for ln, line in logical:
        if not line.strip():
            if cur:
                entries.append(cur)
            cur = None
            continue
        if line.startswith("#") or line.lower().startswith("version:"):
            continue
        m = re.match(r"^([A-Za-z0-9;.\-]+)(::?|:<)\s?(.*)$", line)
        if not m:
            continue
        attr, sep, val = m.group(1).lower(), m.group(2), m.group(3)
        if sep == "::":
            try:
                val = base64.b64decode(val).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                pass
        if attr == "dn":
            if cur:
                entries.append(cur)
            cur = {"dn": val.strip(), "ndn": re.sub(r"\s*,\s*", ",", val.strip().lower()), "_line": ln,
                   "attrs": {}}
            continue
        if cur is None:
            continue
        cur["attrs"].setdefault(attr, []).append((val, ln))
    if cur:
        entries.append(cur)
    return entries

def la(e: Optional[Dict[str, Any]], attr: str) -> Tuple[Optional[str], int]:
    if not e:
        return None, 0
    v = e["attrs"].get(attr.lower())
    if not v:
        return None, int(e.get("_line", 0))
    return v[0][0].strip(), v[0][1]

def parse_kv(text: str) -> Tuple[Dict[str, str], Dict[str, int]]:
    """key=value (Dogtag CS.cfg / profile .cfg)."""
    data: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        data[k.strip()] = v.strip()
        lines[k.strip()] = i
    return data, lines

def parse_ini(text: str) -> Tuple[Dict[str, str], Dict[str, int]]:
    """/etc/ipa/default.conf — sections flattened (global wins)."""
    data: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    section_name = "global"
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        m = re.match(r"^\[([^\]]+)\]$", s)
        if m:
            section_name = m.group(1).strip().lower()
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*[=:]\s*(.*)$", s)
        if m:
            k = m.group(1).lower()
            if section_name != "global" and k in data:
                continue
            data[k] = m.group(2).strip()
            lines[k] = i
    return data, lines

def parse_httpd(text: str) -> List[Tuple[str, str, int, str]]:
    """Return (directive_lower, args, line, enclosing <Location…> header)."""
    out: List[Tuple[str, str, int, str]] = []
    stack: List[str] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if buf:
            s = buf + " " + s
        else:
            start = i
        if s.endswith("\\"):
            buf = s[:-1]
            continue
        buf = ""
        if not s or s.startswith("#"):
            continue
        if s.startswith("</"):
            if stack:
                stack.pop()
            continue
        if s.startswith("<"):
            stack.append(s.strip("<>"))
            continue
        parts = s.split(None, 1)
        out.append((parts[0].lower(), parts[1] if len(parts) > 1 else "", start, stack[-1] if stack else ""))
    return out
