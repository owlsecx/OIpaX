from __future__ import annotations

import stat
from typing import Any, Dict, List

from .bundle import Bundle
from .checks_ipa import Facts
from .config import CONFIG
from .path_helpers import file_mode, mode_str
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — key / secret file permissions
# ═══════════════════════════════════════════════════════════════


def check_perms(b: Bundle, fx: Facts) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    for p, cls in b.perm_targets:
        m = file_mode(p)
        if m is None:
            continue
        disp = b.ctx.display(p)
        ev_s = disp + " mode " + mode_str(p)
        w_r, g_r = bool(m & stat.S_IROTH), bool(m & stat.S_IRGRP)
        g_w, w_w = bool(m & stat.S_IWGRP), bool(m & stat.S_IWOTH)
        if cls == "ca_key":
            if w_r:
                ff.append(finding("OIPA-140", evidence=ev_s, file=disp))
            elif g_r and p.suffix == ".p12":
                ff.append(finding("OIPA-140", evidence=ev_s, file=disp, severity="high"))
        elif cls == "ra_key" and (w_r or g_w or w_w):
            ff.append(finding("OIPA-141", evidence=ev_s, file=disp))
        elif cls == "httpd_key" and (w_r or g_r):
            ff.append(finding("OIPA-145", evidence=ev_s, file=disp))
        elif cls == "nss_key" and w_r:
            ff.append(finding("OIPA-143", evidence=ev_s, file=disp))
        elif cls == "pin" and w_r:
            ff.append(finding("OIPA-142", evidence=ev_s, file=disp))
        elif cls == "keytab" and (w_r or g_r):
            ff.append(finding("OIPA-146", evidence=ev_s, file=disp, severity=None if w_r else "medium"))
        elif cls == "stash" and (w_r or g_r):
            ff.append(finding("OIPA-148", evidence=ev_s, file=disp))
        elif cls == "secret" and w_r and not p.name.endswith(".gpg"):
            ff.append(finding("OIPA-147", evidence=ev_s, file=disp))
        elif cls == "conf" and (g_w or w_w):
            ff.append(finding("OIPA-144", evidence=ev_s, file=disp))
        elif cls == "cscfg" and w_r:
            ff.append(finding("OIPA-149", evidence=ev_s, file=disp))
    fx.summary["sensitive files"] = len(b.perm_targets)
    return ff
