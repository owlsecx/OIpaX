from __future__ import annotations

import grp
import re
from typing import Any, Dict, List, Tuple

from .bundle import Bundle
from .config import CONFIG
from .knowledge_base import _PRIV_GROUPS, _STRONG_AUTH_TYPES, split_vals, tb, to_int
from .parsers import ev, ev_line, parse_ipa_cli
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — ipa config / users / services
# ═══════════════════════════════════════════════════════════════


F_RULE  = ("rule name", "cn")
F_EN    = ("enabled", "ipaenabledflag")
F_UCAT  = ("user category", "usercategory")
F_HCAT  = ("host category", "hostcategory")
F_SCAT  = ("service category", "servicecategory")
F_CCAT  = ("command category", "cmdcategory")
F_RUCAT = ("runas user category", "ipasudorunasusercategory")
F_USERS = ("users", "memberuser_user")
F_UGRP  = ("user groups", "memberuser_group")
F_HOSTS = ("hosts", "memberhost_host")
F_HGRP  = ("host groups", "memberhost_hostgroup")
F_SVCS  = ("services", "hbac services", "memberservice_hbacsvc")
F_SGRP  = ("service groups", "hbac service groups", "memberservice_hbacsvcgroup")
F_SOPT  = ("sudo option", "ipasudoopt")
F_ACMD  = ("sudo allow commands", "memberallowcmd_sudocmd")
F_ACMDG = ("sudo allow command groups", "memberallowcmd_sudocmdgroup")

class Facts:
    """Cross-input facts shared by the checks (global auth types, default group …)."""
    def __init__(self) -> None:
        self.default_group: str = "ipausers"
        self.global_auth: List[str] = []
        self.global_auth_known: bool = False
        self.realm: str = ""
        self.summary: Dict[str, Any] = {}

def _all_entries(b: Bundle, kind: str) -> List[Tuple[str, Dict[str, Any]]]:
    out: List[Tuple[str, Dict[str, Any]]] = []
    for disp, text in b.inputs.get(kind, []):
        for e in parse_ipa_cli(text):
            out.append((disp, e))
    return out

def check_ipa_config(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for disp, e in _all_entries(b, "config"):
        grp = ev(e, "default users group", "ipadefaultprimarygroup")
        if grp is not None:
            fx.default_group = grp.strip()
            fx.summary["default group"] = grp
            if grp.strip().lower() in _PRIV_GROUPS:
                ff.append(finding("OIPA-060", evidence="ipadefaultprimarygroup: " + grp, file=disp,
                                  line=ev_line(e, "default users group", "ipadefaultprimarygroup")))
        names = ("default user authentication types", "ipauserauthtype")
        at = ev(e, *names)
        types = [x.lower() for x in split_vals(at)]
        if at is not None or "default users group" in e or "ipadefaultprimarygroup" in e:
            fx.global_auth, fx.global_auth_known = types, True
            fx.summary["user auth types"] = ", ".join(types) or "(empty)"
            if not types or set(types) <= {"password", "disabled"}:
                ff.append(finding("OIPA-062", evidence="ipauserauthtype: " + (", ".join(types) or "(empty)"),
                                  file=disp, line=ev_line(e, *names)))
            elif "password" in types:
                ff.append(finding("OIPA-066", evidence="ipauserauthtype: " + ", ".join(types), file=disp, line=ev_line(e, *names)))
            elif set(types) & _STRONG_AUTH_TYPES:
                ff.append(finding("OIPA-069", evidence="ipauserauthtype: " + ", ".join(types), file=disp, line=ev_line(e, *names)))
        sel = ev(e, "default selinux user", "ipaselinuxusermapdefault")
        if sel is not None:
            fx.summary["selinux default"] = sel
            if "unconfined_u" in sel:
                ff.append(finding("OIPA-063", evidence="ipaselinuxusermapdefault: " + sel, file=disp,
                                  line=ev_line(e, "default selinux user", "ipaselinuxusermapdefault")))
        for names2 in (("search size limit", "ipasearchrecordslimit"), ("search time limit", "ipasearchtimelimit")):
            v = to_int(ev(e, *names2))
            if v is not None and v <= 0:
                ff.append(finding("OIPA-064", evidence=names2[1] + ": " + str(v), file=disp, line=ev_line(e, *names2)))
        cs = ev(e, "password plugin features", "ipaconfigstring") or ""
        if re.search(r"allownthash", cs, re.I):
            ff.append(finding("OIPA-067", evidence="ipaconfigstring: AllowNThash", file=disp,
                              line=ev_line(e, "password plugin features", "ipaconfigstring")))
        if re.search(r"kdc:\s*disable lockout", cs, re.I):
            ff.append(finding("OIPA-068", evidence="ipaconfigstring: KDC:Disable Lockout", file=disp,
                              line=ev_line(e, "password plugin features", "ipaconfigstring")))
    return ff

def _effective_auth(e: Dict[str, Any], fx: Facts) -> List[str]:
    own = [x.lower() for x in split_vals(ev(e, "user authentication types", "ipauserauthtype"))]
    return own or fx.global_auth

def _far_future(v: str) -> bool:
    y = to_int(v[:4]) if v else None
    return y is not None and y >= 2037

def check_users(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    admins: List[str] = []
    for disp, e in _all_entries(b, "users"):
        login = ev(e, "user login", "uid")
        if not login:
            continue
        line = int(e.get("_line", 0))
        disabled = tb(ev(e, "account disabled", "nsaccountlock")) is True
        if disabled:
            continue
        groups = [g.lower() for g in split_vals(ev(e, "member of groups", "memberof_group"))]
        is_admin = login.lower() == "admin" or "admins" in groups
        if is_admin:
            admins.append(login)
            eff = _effective_auth(e, fx)
            if not eff or "password" in eff or not (set(eff) & _STRONG_AUTH_TYPES):
                src = "user" if ev(e, "user authentication types", "ipauserauthtype") else "global default"
                ff.append(finding("OIPA-070", evidence=login + " — auth types (" + src + "): " +
                                  (", ".join(eff) or "(empty → password)"), file=disp, line=line))
        if login.lower() == "admin":
            ff.append(finding("OIPA-072", evidence="uid=admin enabled", file=disp, line=line))
        exp = ev(e, "password expiration", "krbpasswordexpiration")
        has_pw = tb(ev(e, "password", "has_password"))
        if exp and _far_future(exp.strip()):
            ff.append(finding("OIPA-071", evidence=login + " krbPasswordExpiration " + exp.strip(), file=disp,
                              line=ev_line(e, "password expiration", "krbpasswordexpiration")))
        elif not exp and has_pw is True:
            ff.append(finding("OIPA-071", evidence=login + " has a password but no krbPasswordExpiration", file=disp, line=line))
        flags = to_int(ev(e, "krbticketflags"))
        preauth = tb(ev(e, "requires pre-authentication", "ipakrbrequirespreauth"))
        if preauth is False or (flags is not None and not flags & 128):
            ff.append(finding("OIPA-074", evidence=login + (" krbticketflags=" + str(flags) if flags is not None
                                                           else " requires pre-auth: False"), file=disp, line=line))
    fx.summary["enabled admins"] = len(admins)
    mx = int(CONFIG.get("max_admins", 3))
    if len(admins) > mx:
        ff.append(finding("OIPA-073", evidence=str(len(admins)) + " admins > " + str(mx) + ": " +
                          ", ".join(admins[:8]) + ("…" if len(admins) > 8 else "")))
    return ff

def check_services(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for disp, e in _all_entries(b, "services"):
        pr = ev(e, "principal name", "krbcanonicalname", "krbprincipalname")
        if not pr:
            continue
        line = int(e.get("_line", 0))
        if tb(ev(e, "trusted for delegation", "ipakrbokasdelegate")) is True:
            ff.append(finding("OIPA-080", evidence=pr + " ok_as_delegate=True", file=disp,
                              line=ev_line(e, "trusted for delegation", "ipakrbokasdelegate")))
        if tb(ev(e, "trusted to authenticate as user", "ipakrboktoauthasdelegate")) is True:
            ff.append(finding("OIPA-081", evidence=pr + " ok_to_auth_as_delegate=True", file=disp,
                              line=ev_line(e, "trusted to authenticate as user", "ipakrboktoauthasdelegate")))
        if tb(ev(e, "requires pre-authentication", "ipakrbrequirespreauth")) is False:
            ff.append(finding("OIPA-082", evidence=pr + " requires pre-auth: False", file=disp,
                              line=ev_line(e, "requires pre-authentication", "ipakrbrequirespreauth")))
    return ff
