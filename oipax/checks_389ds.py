from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .bundle import Bundle
from .checks_ipa import Facts
from .knowledge_base import _CLEAR_DS_SCHEMES, _LEGACY_TLS, _STRONG_DS_SCHEMES, _WEAK_CIPHER_RE, mask_secret, split_vals, tb, to_int
from .parsers import la, parse_ldif
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — 389 Directory Server (dse.ldif) & replication
# ═══════════════════════════════════════════════════════════════


def _scheme_of(v: str) -> str:
    m = re.match(r"^\{([^}]+)\}", v.strip())
    return (m.group(1) if m else v.strip()).upper()

# (attribute, rule, predicate on the raw value, text shown when absent)
_DS_SWITCHES: List[Tuple[str, str, Any, str]] = [
    ("nsslapd-unhashed-pw-switch", "OIPA-036", lambda v: (v or "").lower() == "on", ""),
    ("nsslapd-auditlog-logging-enabled", "OIPA-040", lambda v: tb(v) is not True, "(absent → off)"),
    ("nsslapd-auditfaillog-logging-enabled", "OIPA-046", lambda v: tb(v) is not True, "(absent → off)"),
    ("nsslapd-accesslog-logging-enabled", "OIPA-041", lambda v: tb(v) is False, ""),
    ("nsslapd-allow-unauthenticated-binds", "OIPA-042", lambda v: tb(v) is True, ""),
    ("nsslapd-enable-upgrade-hash", "OIPA-047", lambda v: tb(v) is False, ""),
]

def check_dse(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for disp, text in b.inputs.get("dse", []):
        entries = parse_ldif(text)
        byn = {e["ndn"]: e for e in entries}
        cfg = byn.get("cn=config")
        if not cfg:
            ff.append(finding("OIPA-049", file=disp))
        else:
            v, ln = la(cfg, "nsslapd-allow-anonymous-access")
            anon = (v or "on").lower()
            if anon == "on":
                ff.append(finding("OIPA-030", evidence="nsslapd-allow-anonymous-access: " + (v or "(absent → on)"), file=disp, line=ln))
            elif anon == "rootdse":
                ff.append(finding("OIPA-031", evidence="nsslapd-allow-anonymous-access: rootdse", file=disp, line=ln))
            v, ln = la(cfg, "nsslapd-minssf")
            minssf = to_int(v) or 0
            if minssf == 0:
                ff.append(finding("OIPA-032", evidence="nsslapd-minssf: " + (v or "(absent → 0)"), file=disp, line=ln))
            v, ln = la(cfg, "nsslapd-require-secure-binds")
            rsb = tb(v) is True
            if not rsb:
                ff.append(finding("OIPA-033", evidence="nsslapd-require-secure-binds: " + (v or "(absent → off)"), file=disp, line=ln))
            v, ln = la(cfg, "nsslapd-security")
            sec = tb(v) is True
            if not sec:
                ff.append(finding("OIPA-037", evidence="nsslapd-security: " + (v or "(absent → off)"), file=disp, line=ln))
            if sec and rsb and minssf >= 56:
                ff.append(finding("OIPA-048", evidence="security=on minssf=" + str(minssf) + " secure-binds=on", file=disp, line=ln))
            fx.summary["389-DS sec/minssf"] = ("on" if sec else "off") + "/" + str(minssf)
            v, ln = la(cfg, "passwordstoragescheme")
            if v:
                sch = _scheme_of(v)
                if sch in _CLEAR_DS_SCHEMES:
                    ff.append(finding("OIPA-034", evidence="passwordStorageScheme: " + v, file=disp, line=ln))
                elif sch not in _STRONG_DS_SCHEMES and not sch.startswith("PBKDF2"):
                    ff.append(finding("OIPA-035", evidence="passwordStorageScheme: " + v, file=disp, line=ln))
            rv, rln = la(cfg, "nsslapd-rootpw")
            sv, sln = la(cfg, "nsslapd-rootpwstoragescheme")
            if rv:
                if not rv.startswith("{") or _scheme_of(rv) in _CLEAR_DS_SCHEMES:
                    ff.append(finding("OIPA-044", evidence="nsslapd-rootpw: " + mask_secret(rv), file=disp, line=rln))
                elif not _scheme_of(rv).startswith("PBKDF2") and _scheme_of(rv) not in _STRONG_DS_SCHEMES:
                    ff.append(finding("OIPA-043", evidence="nsslapd-rootpw hash prefix {" + _scheme_of(rv) + "}", file=disp, line=rln))
            if sv and _scheme_of(sv) not in _STRONG_DS_SCHEMES and not _scheme_of(sv).startswith("PBKDF2"):
                ff.append(finding("OIPA-043", evidence="nsslapd-rootpwstoragescheme: " + sv, file=disp, line=sln))
            for attr, rid, bad, dflt in _DS_SWITCHES:
                v, ln = la(cfg, attr)
                if bad(v):
                    ff.append(finding(rid, evidence=attr + ": " + (v or dflt), file=disp, line=ln))
        enc = byn.get("cn=encryption,cn=config")
        if enc:
            v, ln = la(enc, "sslversionmin")
            if v and v.strip().lower().replace(" ", "") in _LEGACY_TLS:
                ff.append(finding("OIPA-038", evidence="sslVersionMin: " + v, file=disp, line=ln))
            for legacy in ("nsssl3", "nstls1"):
                lv, lln = la(enc, legacy)
                if tb(lv) is True and legacy == "nsssl3":
                    ff.append(finding("OIPA-038", evidence="nsSSL3: on", file=disp, line=lln))
            v, ln = la(enc, "nsssl3ciphers")
            if v:
                weak = [t for t in split_vals(v) if not t.startswith("-") and _WEAK_CIPHER_RE.search(t.lstrip("+"))]
                if weak:
                    ff.append(finding("OIPA-039", evidence="nsSSL3Ciphers: " + ", ".join(weak[:6]), file=disp, line=ln))
            v, ln = la(enc, "nstlsallowclientrenegotiation")
            if tb(v) is True:
                ff.append(finding("OIPA-045", evidence="nsTLSAllowClientRenegotiation: on", file=disp, line=ln))
        n_agmt = 0
        for e in entries:
            ocs = [x[0].lower() for x in e["attrs"].get("objectclass", [])]
            if "nsds5replicationagreement" not in ocs:
                continue
            n_agmt += 1
            host, _ = la(e, "nsds5replicahost")
            name = (host or e["dn"])[:60]
            tr, tln = la(e, "nsds5replicatransportinfo")
            bm, bln = la(e, "nsds5replicabindmethod")
            trans, bind = (tr or "LDAP").upper(), (bm or "SIMPLE").upper()
            if trans == "LDAP" and bind != "SASL/GSSAPI":
                ff.append(finding("OIPA-050", evidence=name + ": transport=" + trans + " bind=" + bind, file=disp, line=tln or e["_line"]))
            if bind == "SIMPLE":
                ff.append(finding("OIPA-051", evidence=name + ": nsDS5ReplicaBindMethod=SIMPLE", file=disp, line=bln or e["_line"]))
            cr, cln = la(e, "nsds5replicacredentials")
            if cr and not cr.startswith("{"):
                ff.append(finding("OIPA-052", evidence=name + ": nsDS5ReplicaCredentials " + mask_secret(cr), file=disp, line=cln))
        fx.summary["repl agreements"] = n_agmt
    return ff
