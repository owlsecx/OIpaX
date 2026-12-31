from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Tuple

from .bundle import Bundle
from .checks_ipa import F_ACMD, F_CCAT, F_EN, F_HCAT, F_HGRP, F_RUCAT, F_RULE, F_SCAT, F_SOPT, F_UCAT, F_UGRP, Facts, _all_entries
from .config import CONFIG
from .knowledge_base import _SHELL_ESCAPE, split_vals, tb, to_int
from .parsers import ev, ev_line, is_all
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — HBAC / sudo / password policy
# ═══════════════════════════════════════════════════════════════


def _rule_enabled(e: Dict[str, Any]) -> bool:
    return tb(ev(e, *F_EN)) is not False

def _ref_default_group(e: Dict[str, Any], fx: Facts) -> bool:
    return fx.default_group.lower() in [g.lower() for g in split_vals(ev(e, *F_UGRP))]

def check_hbac(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    n = 0
    for disp, e in _all_entries(b, "hbac"):
        name = ev(e, *F_RULE)
        if not name:
            continue
        n += 1
        line = int(e.get("_line", 0))
        en = _rule_enabled(e)
        ucat, hcat, scat = is_all(ev(e, *F_UCAT)), is_all(ev(e, *F_HCAT)), is_all(ev(e, *F_SCAT))
        if name == "allow_all":
            if en:
                ff.append(finding("OIPA-001", evidence="allow_all Enabled: TRUE (usercat/hostcat/servicecat = all)", file=disp, line=line))
            else:
                ff.append(finding("OIPA-005", evidence="allow_all Enabled: FALSE", file=disp, line=line))
            continue
        if not en:
            continue
        if ucat and hcat:
            ff.append(finding("OIPA-002", evidence=name + ": usercategory=all hostcategory=all" +
                              (" servicecategory=all" if scat else ""), file=disp, line=line))
        elif ucat and scat:
            ff.append(finding("OIPA-003", evidence=name + ": usercategory=all servicecategory=all", file=disp, line=line))
        dg = _ref_default_group(e, fx)
        if dg:
            ff.append(finding("OIPA-061", evidence="HBAC " + name + " → user group " + fx.default_group, file=disp,
                              line=ev_line(e, *F_UGRP)))
        hgs = [h.lower() for h in split_vals(ev(e, *F_HGRP))]
        if "ipaservers" in hgs and (ucat or dg):
            ff.append(finding("OIPA-006", evidence=name + ": " + ("all users" if ucat else fx.default_group) +
                              " → host group ipaservers", file=disp, line=ev_line(e, *F_HGRP)))
    fx.summary["hbac rules"] = n
    return ff

def _cmd_base(c: str) -> str:
    c = c.strip().strip('"').split()[0] if c.strip() else ""
    return os.path.basename(c).lower()

def check_sudo(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    n = 0
    for disp, e in _all_entries(b, "sudo"):
        name = ev(e, *F_RULE, "sudo rule name")
        if not name:
            continue
        n += 1
        if not _rule_enabled(e):
            continue
        line = int(e.get("_line", 0))
        ucat, hcat, ccat = is_all(ev(e, *F_UCAT)), is_all(ev(e, *F_HCAT)), is_all(ev(e, *F_CCAT))
        rucat = is_all(ev(e, *F_RUCAT))
        if ucat and hcat and ccat:
            ff.append(finding("OIPA-010", evidence=name + ": usercat=all hostcat=all cmdcat=all", file=disp, line=line))
        elif ccat and (ucat or hcat):
            ff.append(finding("OIPA-011", evidence=name + ": cmdcat=all + " + ("usercat=all" if ucat else
                                                                                "hostcat=all"),
                              file=disp, line=line))
        opts = [o.strip().lower().replace(" ", "") for o in split_vals(ev(e, *F_SOPT))]
        if ccat and any(o in ("!authenticate", "nopasswd") for o in opts):
            ff.append(finding("OIPA-012", evidence=name + ": sudooption !authenticate + cmdcat=all", file=disp, line=ev_line(e, *F_SOPT)))
        bad_env = [o for o in opts if o in ("!env_reset", "setenv") or re.match(r"env_keep\+?=.*(ld_|path|perl|"
                                                                                  r"python)", o)]
        if bad_env:
            ff.append(finding("OIPA-015", evidence=name + ": " + ", ".join(bad_env), file=disp, line=ev_line(e, *F_SOPT)))
        if rucat and not (ucat and hcat and ccat):
            ff.append(finding("OIPA-013", evidence=name + ": runasusercategory=all", file=disp, line=ev_line(e, *F_RUCAT)))
        cmds = split_vals(ev(e, *F_ACMD))
        esc = sorted({c for c in cmds if _cmd_base(c) in _SHELL_ESCAPE})
        if esc:
            ff.append(finding("OIPA-014", evidence=name + ": " + ", ".join(esc[:6]), file=disp, line=ev_line(e, *F_ACMD)))
        if _ref_default_group(e, fx):
            ff.append(finding("OIPA-061", evidence="sudo " + name + " → user group " + fx.default_group, file=disp,
                              line=ev_line(e, *F_UGRP)))
        if ccat and "ipaservers" in [h.lower() for h in split_vals(ev(e, *F_HGRP))]:
            ff.append(finding("OIPA-016", evidence=name + ": cmdcat=all on host group ipaservers", file=disp, line=ev_line(e, *F_HGRP)))
    fx.summary["sudo rules"] = n
    return ff

_PW_FIELDS: Dict[str, Tuple[str, ...]] = {
    "maxlife":  ("max lifetime (days)", "krbmaxpwdlife"),
    "minlife":  ("min lifetime (hours)", "krbminpwdlife"),
    "history":  ("history size", "krbpwdhistorylength"),
    "classes":  ("character classes", "krbpwdmindiffchars"),
    "minlen":   ("min length", "krbpwdminlength"),
    "maxfail":  ("max failures", "krbpwdmaxfailure"),
    "interval": ("failure reset interval (seconds)", "krbpwdfailurecountinterval"),
    "lockout":  ("lockout duration (seconds)", "krbpwdlockoutduration"),
    "dict":     ("dictionary check", "ipapwddictcheck"),
    "usercheck": ("user check", "ipapwdusercheck"),
}

def check_pwpolicy(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    n = 0
    for disp, e in _all_entries(b, "pwpolicy"):
        vals = {k: ev(e, *names) for k, names in _PW_FIELDS.items()}
        if not any(vals[k] is not None for k in ("maxlife", "minlen", "maxfail", "history")):
            continue
        n += 1
        pol = ev(e, "group", "cn") or "global_policy"
        lines = {k: ev_line(e, *names) for k, names in _PW_FIELDS.items()}
        iv = {k: to_int(v) for k, v in vals.items()}
        tag = "[" + pol + "] "
        if iv["minlen"] is not None:
            if iv["minlen"] < 8:
                ff.append(finding("OIPA-020", evidence=tag + "minlength=" + str(iv["minlen"]), file=disp, line=lines["minlen"]))
            elif iv["minlen"] < int(CONFIG.get("min_pw_length", 12)):
                ff.append(finding("OIPA-021", evidence=tag + "minlength=" + str(iv["minlen"]) + " < " +
                                  str(CONFIG.get("min_pw_length")), file=disp, line=lines["minlen"]))
        if iv["classes"] is not None and iv["classes"] < int(CONFIG.get("min_pw_classes", 3)):
            ff.append(finding("OIPA-022", evidence=tag + "minclasses=" + str(iv["classes"]), file=disp, line=lines["classes"]))
        if iv["history"] is not None and iv["history"] < int(CONFIG.get("min_pw_history", 5)):
            ff.append(finding("OIPA-023", evidence=tag + "history=" + str(iv["history"]), file=disp,
                              line=lines["history"], severity="medium" if iv["history"] == 0 else None))
        if iv["maxfail"] is not None:
            if iv["maxfail"] == 0:
                ff.append(finding("OIPA-024", evidence=tag + "maxfail=0", file=disp, line=lines["maxfail"]))
            elif iv["maxfail"] > int(CONFIG.get("max_failures", 10)):
                ff.append(finding("OIPA-025", evidence=tag + "maxfail=" + str(iv["maxfail"]), file=disp, line=lines["maxfail"]))
        if iv["maxfail"]:
            short = []
            if iv["lockout"] is not None and 0 < iv["lockout"] < 300:
                short.append("lockouttime=" + str(iv["lockout"]) + "s")
            if iv["interval"] is not None and 0 < iv["interval"] < 30:
                short.append("failinterval=" + str(iv["interval"]) + "s")
            if short:
                ff.append(finding("OIPA-026", evidence=tag + ", ".join(short), file=disp, line=lines["lockout"] or lines["interval"]))
        if iv["maxlife"] is not None and (iv["maxlife"] == 0 or iv["maxlife"] > int(CONFIG.get("max_pw_life_days",
                                                                                                 365))):
            ff.append(finding("OIPA-027", evidence=tag + "maxlife=" + (str(iv["maxlife"]) + " days" if iv["maxlife"]
                                                                       else "0 (unlimited)"),
                              file=disp, line=lines["maxlife"]))
        if iv["minlife"] == 0 and (iv["history"] or 0) > 0:
            ff.append(finding("OIPA-028", evidence=tag + "minlife=0 with history=" + str(iv["history"]), file=disp, line=lines["minlife"]))
        off = [k for k in ("dict", "usercheck") if vals[k] is not None and tb(vals[k]) is False]
        if off:
            ff.append(finding("OIPA-029", evidence=tag + ", ".join(k + "=False" for k in off), file=disp, line=lines[off[0]]))
        if pol == "global_policy":
            fx.summary["pw minlen/maxfail"] = str(iv["minlen"]) + "/" + str(iv["maxfail"])
    fx.summary["password policies"] = n
    return ff

def check_dns(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for disp, e in _all_entries(b, "dnszone"):
        zone = ev(e, "zone name", "idnsname")
        if not zone:
            continue
        dyn = tb(ev(e, "dynamic update", "idnsallowdynupdate"))
        pol = ev(e, "bind update policy", "idnsupdatepolicy") or ""
        if dyn:
            broad = []
            for g in [x.strip() for x in pol.split(";") if x.strip()]:
                parts = g.split()
                if len(parts) < 3 or parts[0].lower() != "grant":
                    continue
                ident, mtype = parts[1].lower(), parts[2].lower()
                if ident in ("*", "any", "*.") or mtype in ("wildcard", "subdomain", "zonesub", "name", "external"):
                    broad.append(g)
            if broad or not pol.strip():
                ff.append(finding("OIPA-130", evidence=zone + ": " + ("; ".join(broad)[:120] if broad else
                                                                     "dynamic update TRUE without update policy"),
                                  file=disp, line=ev_line(e, "bind update policy", "idnsupdatepolicy")))
        tr = ev(e, "allow transfer", "idnsallowtransfer") or ""
        if re.search(r"(^|[;\s])any\s*;?", tr, re.I):
            ff.append(finding("OIPA-131", evidence=zone + ": allow-transfer " + tr.strip(), file=disp,
                              line=ev_line(e, "allow transfer", "idnsallowtransfer")))
    return ff
