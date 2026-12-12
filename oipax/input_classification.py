from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

# ═══════════════════════════════════════════════════════════════
# INPUT CLASSIFICATION
# ═══════════════════════════════════════════════════════════════


def classify(p: Path, text: str) -> Optional[str]:
    name = p.name.lower()
    head = text[:20000]
    if name == "dse.ldif" or re.search(r"^dn:\s*cn=config\s*$", head, re.M | re.I):
        return "dse"
    if name == "default.conf" and re.search(r"^\s*\[global\]", head, re.M):
        return "default_conf"
    if name == "cs.cfg" or (re.search(r"^internaldb\.", head, re.M) and re.search(r"^(cs\.type|ca\.)", head, re.M)):
        return "cscfg"
    if re.search(r"^policyset\.list\s*=", head, re.M) or re.search(r"^profileId\s*=", head, re.M):
        return "profile"
    if name.endswith(".conf") and re.search(r"^\s*(SSLProtocol|NSSProtocol|SSLEngine|NSSEngine|ProxyPassMatch|"
                                             r"SessionCookieName|<Location\s+\"?/ipa|RewriteRule|"
                                             r"SSLCipherSuite|NSSCipherSuite)", head, re.M | re.I):
        return "httpd"
    if re.search(r"^\s*\[global\]", head, re.M) and re.search(r"^\s*realm\s*=", head, re.M):
        return "default_conf"
    low = head.lower()
    if re.search(r"^\s*(sudo rule name|command category|cmdcategory|sudo allow commands|sudo option|ipasudoopt|"
                 r"runas user category)\s*:", low, re.M) or "sudo rule" in low:
        return "sudo"
    if re.search(r"^\s*(service category|servicecategory|hbac services|source host category)\s*:", low, re.M) or \
            "hbac rule" in low:
        return "hbac"
    if re.search(r"^\s*(max lifetime \(days\)|krbmaxpwdlife|min length|krbpwdminlength)\s*:", low, re.M):
        return "pwpolicy"
    if re.search(r"^\s*(default users group|ipadefaultprimarygroup|default selinux user|"
                 r"default user authentication types)\s*:", low, re.M):
        return "config"
    if re.search(r"^\s*(zone name|idnsname)\s*:", low, re.M) and re.search(r"(dynamic update|idnsallowdynupdate|"
                                                                           r"soa serial|authoritative nameserver)",
                                                                           low):
        return "dnszone"
    if re.search(r"^\s*(user login|uid)\s*:", low, re.M):
        return "users"
    if re.search(r"^\s*(principal name|krbcanonicalname|krbprincipalname)\s*:", low, re.M):
        return "services"
    return None
