from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set

from .bundle import Bundle
from .checks_ipa import Facts
from .config import CONFIG
from .knowledge_base import _WEAK_CIPHER_RE, duration_minutes, split_vals, tb, to_int
from .parsers import parse_httpd, parse_ini
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — httpd, default.conf, sessions
# ═══════════════════════════════════════════════════════════════


_ALL_PROTOS = ["tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"]

def ssl_protocols(args: str) -> Set[str]:
    on: Set[str] = set()
    for t in args.split():
        tl = t.lower()
        op = tl[0] if tl[0] in "+-" else "+"
        name = tl.lstrip("+-")
        names = _ALL_PROTOS if name == "all" else [{"tlsv1.0": "tlsv1"}.get(name, name)]
        for n in names:
            if op == "-":
                on.discard(n)
            else:
                on.add(n)
    return on

def nss_protocols(args: str) -> Set[str]:
    out: Set[str] = set()
    for t in split_vals(args.replace(" ", ",")):
        tl = {"tlsv1.0": "tlsv1"}.get(t.lower(), t.lower())
        out.add(tl)
    return out

def check_httpd(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    has_ipa_conf, has_rewrite, nss_on, ssl_seen = False, False, False, False
    for disp, text in b.inputs.get("httpd", []):
        name = Path(disp).name.lower()
        dirs = parse_httpd(text)
        if name == "ipa.conf" or any(d[0] == "sessioncookiename" for d in dirs):
            has_ipa_conf = True
        for dname, args, line, loc in dirs:
            a = args.strip().strip('"')
            if dname == "sslprotocol":
                ssl_seen = True
                weak = sorted(ssl_protocols(a) & {"sslv2", "sslv3", "tlsv1", "tlsv1.1"})
                if weak:
                    ff.append(finding("OIPA-110", evidence="SSLProtocol " + a + "  → enables " + ", ".join(weak), file=disp, line=line))
            elif dname == "nssprotocol":
                weak = sorted(nss_protocols(a) & {"sslv2", "sslv3", "tlsv1", "tlsv1.1"})
                if weak:
                    ff.append(finding("OIPA-110", evidence="NSSProtocol " + a, file=disp, line=line))
            elif dname == "sslciphersuite":
                toks = [t for t in re.split(r"[:\s]+", a.split()[-1] if " " in a and a.split()[0].upper() in
                                            ("SSL", "TLSV1.3") else a) if t]
                weak = [t for t in toks if not t.startswith("!") and not t.startswith("-") and
                        t.upper() != "PROFILE=SYSTEM" and _WEAK_CIPHER_RE.search(t.lstrip("+"))]
                if weak:
                    ff.append(finding("OIPA-111", evidence="SSLCipherSuite … " + ":".join(weak[:6]), file=disp, line=line))
            elif dname == "nssciphersuite":
                weak = [t for t in split_vals(a) if t.startswith("+") and _WEAK_CIPHER_RE.search(t[1:])]
                if weak:
                    ff.append(finding("OIPA-111", evidence="NSSCipherSuite … " + ",".join(weak[:6]), file=disp, line=line))
            elif dname == "sslcompression" and tb(a) is True:
                ff.append(finding("OIPA-112", evidence="SSLCompression on", file=disp, line=line))
            elif dname == "nssengine" and tb(a) is True:
                nss_on = True
            elif dname == "nssrenegotiation" and tb(a) is True:
                safe = any(x[0] == "nssrequiresafenegotiation" and tb(x[1]) is True for x in dirs)
                if not safe:
                    ff.append(finding("OIPA-113", evidence="NSSRenegotiation on", file=disp, line=line))
            elif dname == "rewriterule" and re.search(r"\^?/ipa", a) and "https://" in a:
                has_rewrite = True
            elif dname == "redirect" and "/ipa" in a and "https://" in a:
                has_rewrite = True
            elif dname in ("sslverifyclient", "nssverifyclient") and a.lower() == "none" and \
                    re.search(r"/(ca|kra)/(agent|admin)|/ca/ee/ca/profileSubmitSSLClient", loc, re.I):
                ff.append(finding("OIPA-117", evidence=loc[:70] + " → " + dname + " none", file=disp, line=line))
            elif dname == "sessioncookiename":
                low = a.lower()
                miss = [x for x in ("secure", "httponly") if x not in low]
                if miss:
                    ff.append(finding("OIPA-122", evidence="SessionCookieName " + a + "  (missing " +
                                      "/".join(miss) + ")", file=disp, line=line))
            elif dname == "sessionmaxage":
                sec = to_int(a)
                if sec is not None and (sec == 0 or sec / 60 > int(CONFIG.get("max_session_min", 60))):
                    ff.append(finding("OIPA-120", evidence="SessionMaxAge " + a + (" (unlimited)" if sec == 0 else
                                                                                   ""), file=disp, line=line))
    if has_ipa_conf and not has_rewrite:
        ff.append(finding("OIPA-116", evidence="no RewriteRule ^/ipa/… https:// in the supplied httpd files"))
    if nss_on:
        ff.append(finding("OIPA-114", evidence="NSSEngine on" + (" (mod_ssl also configured)" if ssl_seen else "")))
    return ff

def check_default_conf(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for disp, text in b.inputs.get("default_conf", []):
        d, L = parse_ini(text)
        for k in ("realm", "domain", "host", "server"):
            if d.get(k):
                fx.summary.setdefault(k, d[k])
        if d.get("realm"):
            fx.realm = d["realm"]
        for k in ("xmlrpc_uri", "jsonrpc_uri"):
            if d.get(k, "").lower().startswith("http://"):
                ff.append(finding("OIPA-125", evidence=k + " = " + d[k], file=disp, line=L.get(k, 0)))
        lu = d.get("ldap_uri", "")
        if lu.lower().startswith("ldap://"):
            host = re.sub(r"^ldap://", "", lu, flags=re.I).split("/")[0].split(":")[0].lower()
            if host not in ("localhost", "127.0.0.1", "[::1]", "::1"):
                ff.append(finding("OIPA-126", evidence="ldap_uri = " + lu, file=disp, line=L.get("ldap_uri", 0)))
        if tb(d.get("debug")) is True:
            ff.append(finding("OIPA-127", evidence="debug = " + d["debug"], file=disp, line=L.get("debug", 0)))
        if d.get("mode", "").lower() == "developer":
            ff.append(finding("OIPA-128", evidence="mode = developer", file=disp, line=L.get("mode", 0)))
        sad = d.get("session_auth_duration")
        if sad:
            mins = duration_minutes(sad)
            fx.summary["session duration"] = sad
            if mins is not None and mins > int(CONFIG.get("max_session_min", 60)):
                ff.append(finding("OIPA-120", evidence="session_auth_duration = " + sad + " (" + str(int(mins)) +
                                  " min)", file=disp, line=L.get("session_auth_duration", 0)))
    return ff
