from __future__ import annotations

from .presence import path_exists, path_is_file
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .finding_model import KINDS
from .input_classification import classify
from .path_helpers import Ctx
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# BUNDLE  (everything known about one IdM server)
# ═══════════════════════════════════════════════════════════════


class Bundle:
    def __init__(self, ctx: Ctx, label: str = "IdM server") -> None:
        self.ctx = ctx
        self.label = label
        self.inputs: Dict[str, List[Tuple[str, str]]] = {k: [] for k in KINDS}   # kind → [(display, text)]
        self.notes: List[Dict[str, Any]] = []
        self.perm_targets: List[Tuple[Path, str]] = []
        self._seen: Set[str] = set()

    def _read(self, p: Path) -> Optional[str]:
        try:
            if p.stat().st_size > 64 * 1024 * 1024:
                self.notes.append(finding("OIPA-192", file=self.ctx.display(p), evidence="file larger than 64 MiB"))
                return None
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.notes.append(finding("OIPA-192", file=self.ctx.display(p), evidence=type(e).__name__ + ": " + str(e)))
            return None

    def add(self, p: Path, kind: Optional[str] = None) -> Optional[str]:
        key = str(p.resolve()) if path_exists(p) else str(p)
        if key in self._seen:
            return None
        self._seen.add(key)
        text = self._read(p)
        if text is None:
            return None
        k = kind or classify(p, text)
        if k not in KINDS:
            self.notes.append(finding("OIPA-191", file=self.ctx.display(p), evidence="type not recognised"))
            return None
        self.inputs[k].append((self.ctx.display(p), text))
        return k

    def add_dir(self, d: Path, max_files: int = 400) -> int:
        n = 0
        for dp, dn, fn in os.walk(d):
            dn[:] = [x for x in dn if not x.startswith(".")]
            for f in sorted(fn):
                if n >= max_files:
                    return n
                p = Path(dp) / f
                if path_is_file(p) and not f.startswith(".") and p.suffix.lower() not in (".gz", ".p12", ".db", ".key",
                                                                                      ".pem", ".crt", ".keytab"):
                    if self.add(p):
                        n += 1
        return n

    def has(self, kind: str) -> bool:
        return bool(self.inputs.get(kind))

# Standard server locations (relative to / or --root) → input kind.
_STD_FILES: List[Tuple[str, str]] = [
    ("etc/ipa/default.conf", "default_conf"), ("etc/ipa/server.conf", "default_conf"),
    ("etc/dirsrv/slapd-*/dse.ldif", "dse"),
    ("var/lib/pki/pki-tomcat/conf/ca/CS.cfg", "cscfg"), ("etc/pki/pki-tomcat/ca/CS.cfg", "cscfg"),
    ("var/lib/pki/pki-tomcat/ca/profiles/ca/*.cfg", "profile"),
    ("etc/httpd/conf.d/ipa.conf", "httpd"), ("etc/httpd/conf.d/ipa-rewrite.conf", "httpd"),
    ("etc/httpd/conf.d/ipa-pki-proxy.conf", "httpd"), ("etc/httpd/conf.d/nss.conf", "httpd"),
    ("etc/httpd/conf.d/ssl.conf", "httpd"),
]

# Sensitive files (glob relative to root) → permission class used by check_perms().
_SENSITIVE: List[Tuple[str, str]] = [
    ("root/cacert.p12", "ca_key"), ("root/kracert.p12", "ca_key"),
    ("var/lib/pki/pki-tomcat/alias/key4.db", "ca_key"), ("var/lib/pki/pki-tomcat/alias/key3.db", "ca_key"),
    ("etc/pki/pki-tomcat/alias/key4.db", "ca_key"), ("var/lib/ipa/ra-agent.key", "ra_key"),
    ("var/lib/ipa/private/httpd.key", "httpd_key"),
    ("etc/httpd/alias/key4.db", "nss_key"), ("etc/httpd/alias/key3.db", "nss_key"),
    ("etc/dirsrv/slapd-*/key4.db", "nss_key"), ("etc/dirsrv/slapd-*/key3.db", "nss_key"),
    ("etc/dirsrv/slapd-*/pin.txt", "pin"), ("etc/dirsrv/slapd-*/pwdfile.txt", "pin"),
    ("etc/httpd/alias/pwdfile.txt", "pin"), ("etc/pki/pki-tomcat/password.conf", "pin"),
    ("var/lib/pki/pki-tomcat/conf/password.conf", "pin"),
    ("etc/httpd/conf/ipa.keytab", "keytab"), ("etc/dirsrv/ds.keytab", "keytab"), ("etc/krb5.keytab", "keytab"),
    ("var/kerberos/krb5kdc/.k5.*", "stash"),
    ("var/lib/ipa/passwds/*", "secret"), ("var/lib/ipa/backup/*/*", "secret"),
    ("etc/ipa/default.conf", "conf"), ("etc/ipa/server.conf", "conf"),
    ("var/lib/pki/pki-tomcat/conf/ca/CS.cfg", "cscfg"), ("etc/pki/pki-tomcat/ca/CS.cfg", "cscfg"),
]

def load_root(b: Bundle, base: Path, max_profiles: int = 200) -> int:
    n = 0
    for pat, kind in _STD_FILES:
        hits = sorted(base.glob(pat))
        if kind == "profile":
            hits = hits[:max_profiles]
        for p in hits:
            if path_is_file(p) and b.add(p, kind):
                n += 1
    for pat, cls in _SENSITIVE:
        for p in sorted(base.glob(pat)):
            if path_is_file(p):
                b.perm_targets.append((p, cls))
    return n
