from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .bundle import Bundle
from .checks_ipa import Facts
from .config import CONFIG
from .knowledge_base import _STRONG_PROFILE_AUTH, mask_secret, split_vals, tb, to_int
from .parsers import parse_kv
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — Dogtag CS.cfg & certificate profiles
# ═══════════════════════════════════════════════════════════════


_SECRET_CFG_KEY_RE = re.compile(r"(?i)(^|\.)(password|pwd|pin|passwd|secret)$")
_WEAK_SIG_RE = re.compile(r"(?i)^(md2|md5|sha1|sha-1)with")

_CS_SWITCHES: List[Tuple[str, str, Any]] = [
    ("log.instance.SignedAudit.enable", "OIPA-093", lambda d: tb(d.get("log.instance.SignedAudit.enable")) is False),
    ("ca.crl.MasterCRL.enable", "OIPA-095",
     lambda d: tb(d.get("ca.crl.MasterCRL.enable")) is False and tb(d.get("ca.crl.MasterCRL.enableCRLUpdates")) is not False),
    ("ca.enableNonces", "OIPA-096", lambda d: tb(d.get("ca.enableNonces")) is False),
    ("debug.enabled", "OIPA-097", lambda d: tb(d.get("debug.enabled")) is True),
]

def check_cscfg(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for disp, text in b.inputs.get("cscfg", []):
        d, L = parse_kv(text)
        sc = d.get("internaldb.ldapconn.secureConn")
        if sc is not None and tb(sc) is False:
            host = d.get("internaldb.ldapconn.host", "")
            ff.append(finding("OIPA-090", evidence="internaldb.ldapconn.secureConn=false host=" + host, file=disp,
                              line=L.get("internaldb.ldapconn.secureConn", 0),
                              severity="medium" if host in ("localhost", "127.0.0.1", "::1") else None))
        for k, v in d.items():
            if _SECRET_CFG_KEY_RE.search(k) and v and not v.startswith("<") and v.lower() not in ("none", "null"):
                ff.append(finding("OIPA-091", evidence=k + "=" + mask_secret(v), file=disp, line=L.get(k, 0)))
        for k in ("ca.signing.defaultSigningAlgorithm", "ca.crl.MasterCRL.signingAlgorithm",
                  "ca.ocsp_signing.defaultSigningAlgorithm", "ca.signing.signingAlgorithm"):
            v = d.get(k, "")
            if v and _WEAK_SIG_RE.match(v):
                ff.append(finding("OIPA-092", evidence=k + "=" + v, file=disp, line=L.get(k, 0)))
        for k, rid, bad in _CS_SWITCHES:
            if bad(d):
                ff.append(finding(rid, evidence=k + "=" + d.get(k, ""), file=disp, line=L.get(k, 0)))
        for k in ("ca.signing.keysize", "preop.cert.signing.keysize"):
            ks = to_int(d.get(k))
            if ks is not None and 0 < ks < 2048 and d.get(k.replace("keysize", "keytype"), "rsa").lower() == "rsa":
                ff.append(finding("OIPA-098", evidence=k + "=" + str(ks), file=disp, line=L.get(k, 0)))
        for k, v in d.items():
            m = re.match(r"^auths\.instance\.([^.]+)\.pluginName$", k)
            if m and v in ("UidPwdDirAuth", "FlatFileAuth", "UdnPwdDirAuth", "UidPwdPinDirAuth"):
                ff.append(finding("OIPA-099", evidence=m.group(1) + " → " + v, file=disp, line=L.get(k, 0)))
        fx.summary["dogtag signing"] = d.get("ca.signing.defaultSigningAlgorithm", "?")
    return ff

_CA_PROFILES: Set[str] = {"cacacert", "cainstallcacert", "cacrosssignedcacert", "cacmccacert", "casubca",
                          "subca", "cainstallcacertrenew"}

def check_profiles(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    n = 0
    for disp, text in b.inputs.get("profile", []):
        d, L = parse_kv(text)
        pid = d.get("profileId") or Path(disp).stem
        if tb(d.get("enable", "true")) is False:
            continue
        n += 1
        auth = d.get("auth.instance_id", "").strip()
        strong = auth.lower() in _STRONG_PROFILE_AUTH
        def ln(k: str) -> int:
            return L.get(k, 0)
        defaults: Dict[str, str] = {k[:-len(".default.class_id")]: v for k, v in d.items()
                                    if k.endswith(".default.class_id")}
        constraints: Dict[str, str] = {k[:-len(".constraint.class_id")]: v for k, v in d.items()
                                       if k.endswith(".constraint.class_id")}
        san_keys: List[str] = []
        for base, cls in defaults.items():
            if cls == "userExtensionDefaultImpl" and d.get(base + ".default.params.userExtOID", "") == "2.5.29.17":
                san_keys.append(base + ".default.class_id")
            if cls == "subjectAltNameExtDefaultImpl":
                for k, v in d.items():
                    if k.startswith(base + ".default.params.subjAltExtPattern_") and "$request." in v and \
                            "auth_token" not in v:
                        san_keys.append(k)
        for k, v in d.items():
            if re.match(r"^input\.[^.]+\.class_id$", k) and v == "subjectAltNameExtInputImpl":
                san_keys.append(k)
        if san_keys:
            if strong:
                ff.append(finding("OIPA-107", evidence=pid + ": " + san_keys[0] + " (auth=" + auth + ")", file=disp, line=ln(san_keys[0])))
            else:
                ff.append(finding("OIPA-100", evidence=pid + ": " + san_keys[0] + " (auth=" + (auth or "none") + ")",
                                  file=disp, line=ln(san_keys[0])))
        for base, cls in defaults.items():
            if cls == "userSubjectNameDefaultImpl" and not strong:
                ff.append(finding("OIPA-101", evidence=pid + ": " + base + " userSubjectNameDefaultImpl", file=disp,
                                  line=ln(base + ".default.class_id")))
            if cls == "basicConstraintsExtDefaultImpl" and tb(d.get(base + ".default.params.basicConstraintsIsCA")) \
                    is True and pid.lower() not in _CA_PROFILES:
                ff.append(finding("OIPA-106", evidence=pid + ": basicConstraintsIsCA=true", file=disp,
                                  line=ln(base + ".default.params.basicConstraintsIsCA")))
            if cls in ("validityDefaultImpl", "caValidityDefaultImpl"):
                rk = base + ".default.params.range"
                r = to_int(d.get(rk))
                unit = d.get(base + ".default.params.rangeUnit", "day").lower()
                days = None if r is None else r * {"year": 365, "month": 30, "day": 1, "hour": 0}.get(unit, 1)
                if days and days > int(CONFIG.get("max_cert_days", 825)) and pid.lower() not in _CA_PROFILES:
                    ff.append(finding("OIPA-103", evidence=pid + ": validity " + str(days) + " days", file=disp, line=ln(rk)))
            if cls == "signingAlgDefaultImpl":
                sk = base + ".default.params.signingAlg"
                if _WEAK_SIG_RE.match(d.get(sk, "")):
                    ff.append(finding("OIPA-105", evidence=pid + ": signingAlg=" + d.get(sk, ""), file=disp, line=ln(sk)))
        for base, cls in constraints.items():
            if cls == "keyConstraintImpl":
                kk = base + ".constraint.params.keyParameters"
                small = [x for x in split_vals(d.get(kk, "")) if x.isdigit() and int(x) < 2048]
                if small and d.get(base + ".constraint.params.keyType", "RSA").upper() in ("RSA", "-", ""):
                    ff.append(finding("OIPA-104", evidence=pid + ": keyParameters " + d.get(kk, ""), file=disp, line=ln(kk)))
            if cls == "signingAlgConstraintImpl":
                sk = base + ".constraint.params.signingAlgsAllowed"
                weak = [x for x in split_vals(d.get(sk, "")) if _WEAK_SIG_RE.match(x)]
                if weak:
                    ff.append(finding("OIPA-105", evidence=pid + ": allows " + ", ".join(weak), file=disp, line=ln(sk)))
        if not auth and tb(d.get("visible", "true")) is not False and d.get("profileId") != "caInstallCACert":
            ff.append(finding("OIPA-102", evidence=pid + ": enable=true auth.instance_id=(empty)", file=disp,
                              line=ln("auth.instance_id") or ln("enable")))
    fx.summary["profiles audited"] = n
    return ff
