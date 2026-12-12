from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

from .audit_scoring import audit_bundles
from .bundle import Bundle, load_root
from .config import CONFIG, _DEFAULT_CONFIG
from .exports import EXPORTERS
from .hardened_templates import HARDENED_TEMPLATES
from .knowledge_base import mask_secret
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = ["DemoDirMgr-Plaintext-Secret1", "Repl-Plaintext-Cred-777", "Cs-Plaintext-Db-Pass-42"]

_DEMO_WEAK: Dict[str, Tuple[str, int, str]] = {
    # relative path → (content, mode, kind-hint)
    "etc/ipa/default.conf": ("""# OIpaX demo — deliberately weak /etc/ipa/default.conf
[global]
basedn = dc=example,dc=test
realm = EXAMPLE.TEST
domain = example.test
server = ipa1.example.test
host = ipa1.example.test
xmlrpc_uri = http://ipa1.example.test/ipa/xml
ldap_uri = ldap://ipa1.example.test
mode = developer
debug = True
session_auth_duration = 12 hours
session_duration_type = inactivity_timeout
""", 0o666, ""),
    "etc/dirsrv/slapd-EXAMPLE-TEST/dse.ldif": ("""dn: cn=config
nsslapd-allow-anonymous-access: on
nsslapd-minssf: 0
nsslapd-require-secure-binds: off
nsslapd-security: off
passwordStorageScheme: CLEAR
nsslapd-rootpwstoragescheme: SSHA
nsslapd-rootpw: DemoDirMgr-Plaintext-Secret1
nsslapd-unhashed-pw-switch: on
nsslapd-auditlog-logging-enabled: off
nsslapd-allow-unauthenticated-binds: on
nsslapd-enable-upgrade-hash: off

dn: cn=encryption,cn=config
sslVersionMin: TLS1.0
nsSSL3: on
nsSSL3Ciphers: +all,+rc4_128_md5,+tls_rsa_with_3des_e
 de_cbc_sha
nsTLSAllowClientRenegotiation: on

dn: cn=meToipa2.example.test,cn=replica,cn=dc\\3Dexample\\2Cdc\\3Dtest,cn=mapping tree,cn=config
objectClass: top
objectClass: nsds5replicationagreement
cn: meToipa2.example.test
nsDS5ReplicaHost: ipa2.example.test
nsDS5ReplicaTransportInfo: LDAP
nsDS5ReplicaBindMethod: SIMPLE
nsDS5ReplicaBindDN: cn=replication manager,cn=config
nsDS5ReplicaCredentials: Repl-Plaintext-Cred-777
nsds5ReplicaEnabled: off
""", 0o600, ""),
    "var/lib/pki/pki-tomcat/conf/ca/CS.cfg": ("""cs.type=CA
instanceId=pki-tomcat
internaldb.ldapconn.host=ipa1.example.test
internaldb.ldapconn.port=389
internaldb.ldapconn.secureConn=false
internaldb.ldapauth.authtype=BasicAuth
internaldb.ldapauth.bindDN=cn=Directory Manager
internaldb.ldapauth.password=Cs-Plaintext-Db-Pass-42
ca.signing.defaultSigningAlgorithm=SHA1withRSA
ca.signing.keysize=1024
ca.crl.MasterCRL.enable=false
ca.enableNonces=false
log.instance.SignedAudit.enable=false
debug.enabled=true
auths.instance.flatFileAuth.pluginName=FlatFileAuth
""", 0o644, ""),
    "var/lib/pki/pki-tomcat/ca/profiles/ca/caWebServerOpen.cfg": ("""profileId=caWebServerOpen
classId=caEnrollImpl
enable=true
visible=true
auth.instance_id=
input.list=i1,i2
input.i1.class_id=certReqInputImpl
input.i2.class_id=subjectAltNameExtInputImpl
policyset.list=serverCertSet
policyset.serverCertSet.list=1,2,3,4,5,6
policyset.serverCertSet.1.default.class_id=userSubjectNameDefaultImpl
policyset.serverCertSet.2.default.class_id=validityDefaultImpl
policyset.serverCertSet.2.default.params.range=1825
policyset.serverCertSet.3.constraint.class_id=keyConstraintImpl
policyset.serverCertSet.3.constraint.params.keyType=RSA
policyset.serverCertSet.3.constraint.params.keyParameters=1024,2048,3072
policyset.serverCertSet.3.default.class_id=userKeyDefaultImpl
policyset.serverCertSet.4.default.class_id=userExtensionDefaultImpl
policyset.serverCertSet.4.default.params.userExtOID=2.5.29.17
policyset.serverCertSet.5.constraint.class_id=signingAlgConstraintImpl
policyset.serverCertSet.5.constraint.params.signingAlgsAllowed=SHA1withRSA,SHA256withRSA
policyset.serverCertSet.5.default.class_id=signingAlgDefaultImpl
policyset.serverCertSet.5.default.params.signingAlg=-
policyset.serverCertSet.6.default.class_id=basicConstraintsExtDefaultImpl
policyset.serverCertSet.6.default.params.basicConstraintsIsCA=true
""", 0o644, ""),
    "etc/httpd/conf.d/ssl.conf": ("""SSLEngine on
SSLProtocol all -SSLv2
SSLCipherSuite ALL:RC4-SHA:DES-CBC3-SHA:!aNULL
SSLCompression on
""", 0o644, ""),
    "etc/httpd/conf.d/nss.conf": ("""NSSEngine on
NSSProtocol SSLv3,TLSv1.0,TLSv1.2
NSSCipherSuite +rsa_rc4_128_md5,+ecdhe_rsa_aes_128_gcm_sha_256
NSSRenegotiation on
NSSRequireSafeNegotiation off
""", 0o644, ""),
    "etc/httpd/conf.d/ipa.conf": ("""<Location "/ipa">
  AuthType GSSAPI
  Session On
  SessionCookieName ipa_session path=/ipa;
  SessionMaxAge 86400
</Location>
""", 0o644, ""),
    "etc/httpd/conf.d/ipa-pki-proxy.conf": ("""<LocationMatch "^/ca/agent|^/kra/agent|^/ca/admin">
    SSLOptions +StdEnvVars +ExportCertData +StrictRequire +OptRenegotiate
    SSLVerifyClient none
    ProxyPassMatch ajp://localhost:8009
</LocationMatch>
""", 0o644, ""),
    # key material placeholders (permission checks only)
    "root/cacert.p12": ("DEMO-PLACEHOLDER\n", 0o644, ""),
    "var/lib/ipa/ra-agent.key": ("DEMO-PLACEHOLDER\n", 0o644, ""),
    "var/lib/ipa/private/httpd.key": ("DEMO-PLACEHOLDER\n", 0o640, ""),
    "etc/dirsrv/slapd-EXAMPLE-TEST/pin.txt": ("DEMO-PLACEHOLDER\n", 0o644, ""),
    "etc/dirsrv/slapd-EXAMPLE-TEST/key4.db": ("DEMO-PLACEHOLDER\n", 0o644, ""),
    "etc/httpd/conf/ipa.keytab": ("DEMO-PLACEHOLDER\n", 0o644, ""),
    "var/kerberos/krb5kdc/.k5.EXAMPLE.TEST": ("DEMO-PLACEHOLDER\n", 0o640, ""),
    # `ipa` command exports
    "exports/config.txt": ("""  Default users group: editors
  Search time limit: 2
  Search size limit: -1
  Password Expiration Notification (days): 0
  Password plugin features: AllowNThash, KDC:Disable Lockout
  Default SELinux user: unconfined_u:s0-s0:c0.c1023
""", 0o600, "config"),
    "exports/pwpolicy.txt": ("""  Group: global_policy
  Max lifetime (days): 0
  Min lifetime (hours): 0
  History size: 0
  Character classes: 0
  Min length: 6
  Max failures: 0
  Failure reset interval (seconds): 60
  Lockout duration (seconds): 600

  Group: contractors
  Max lifetime (days): 3650
  Min lifetime (hours): 0
  History size: 3
  Character classes: 1
  Min length: 10
  Priority: 10
  Max failures: 50
  Failure reset interval (seconds): 10
  Lockout duration (seconds): 30
  Dictionary check: False
""", 0o600, "pwpolicy"),
    "exports/hbac.txt": ("""3 HBAC rules matched
  Rule name: allow_all
  User category: all
  Host category: all
  Service category: all
  Enabled: True

  Rule name: everyone-everywhere-ssh
  User category: all
  Host category: all
  Enabled: True
  HBAC Services: sshd

  Rule name: staff-on-idm
  User category: all
  Host Groups: ipaservers
  Service category: all
  Enabled: True
""", 0o600, "hbac"),
    "exports/sudo.txt": ("""4 Sudo Rules matched
  Rule name: everything
  Enabled: True
  User category: all
  Host category: all
  Command category: all
  RunAs User category: all

  Rule name: editors-nopasswd
  Enabled: True
  Host category: all
  Command category: all
  User Groups: editors
  Sudo Option: !authenticate, !env_reset

  Rule name: helpdesk-tools
  Enabled: True
  User Groups: helpdesk
  Host Groups: workstations
  Sudo Allow Commands: /usr/bin/vim, /usr/bin/less, /usr/bin/systemctl restart sssd
  RunAs User category: all

  Rule name: idm-ops
  Enabled: True
  User Groups: idm-ops
  Host Groups: ipaservers
  Command category: all
""", 0o600, "sudo"),
    "exports/users.txt": ("""  User login: admin
  Account disabled: False
  Password: True
  Member of groups: admins, trust admins

  User login: svc_backup
  Password: True
  Password expiration: 20380119031407Z
  Member of groups: ipausers
  Account disabled: False

  User login: jdoe
  Password: True
  Member of groups: ipausers, admins
  User authentication types: password
  Password expiration: 20261201000000Z
  Account disabled: False

  User login: legacy
  Password: True
  krbticketflags: 0
  Password expiration: 20270101000000Z
  Account disabled: False
""", 0o600, "users"),
    "exports/services.txt": ("""  Principal name: HTTP/web.example.test@EXAMPLE.TEST
  Trusted for delegation: True
  Trusted to authenticate as user: True
  Requires pre-authentication: False
""", 0o600, "services"),
    "exports/dnszone.txt": ("""  Zone name: example.test.
  BIND update policy: grant EXAMPLE.TEST krb5-self * A; grant EXAMPLE.TEST zonesub ANY;
  Dynamic update: TRUE
  Allow transfer: any;
""", 0o600, "dnszone"),
}

_DEMO_HARD_EXPORTS: Dict[str, str] = {
    "config.txt": """  Default users group: ipausers
  Search time limit: 2
  Search size limit: 100
  Password Expiration Notification (days): 7
  Password plugin features: KDC:Disable Last Success
  Default SELinux user: user_u:s0
  Default user authentication types: otp
""",
    "pwpolicy.txt": """  Group: global_policy
  Max lifetime (days): 90
  Min lifetime (hours): 1
  History size: 12
  Character classes: 3
  Min length: 14
  Max failures: 6
  Failure reset interval (seconds): 60
  Lockout duration (seconds): 600
  Dictionary check: True
  User check: True
""",
    "hbac.txt": """  Rule name: allow_all
  User category: all
  Host category: all
  Service category: all
  Enabled: False

  Rule name: idm-admins-ssh
  Enabled: True
  User Groups: admins
  Host Groups: ipaservers
  HBAC Services: sshd
""",
    "sudo.txt": """  Rule name: web-restart
  Enabled: True
  User Groups: webops
  Host Groups: webservers
  Sudo Allow Commands: /usr/bin/systemctl restart httpd
""",
    "users.txt": """  User login: admin
  Password: True
  Password expiration: 20261201000000Z
  Member of groups: admins
  User authentication types: otp
  Account disabled: False

  User login: jdoe
  Password: True
  Password expiration: 20261101000000Z
  Member of groups: ipausers
  Account disabled: False
""",
    "services.txt": """  Principal name: HTTP/web.example.test@EXAMPLE.TEST
  Keytab: True
  Trusted for delegation: False
  Trusted to authenticate as user: False
  Requires pre-authentication: True
""",
    "dnszone.txt": """  Zone name: example.test.
  BIND update policy: grant EXAMPLE.TEST krb5-self * A; grant EXAMPLE.TEST krb5-self * AAAA; grant EXAMPLE.TEST krb5-self * SSHFP;
  Dynamic update: TRUE
  Allow transfer: none;
""",
}

_DEMO_HARD_AGMT = """
dn: cn=meToipa2.example.test,cn=replica,cn=dc\\3Dexample\\2Cdc\\3Dtest,cn=mapping tree,cn=config
objectClass: top
objectClass: nsds5replicationagreement
cn: meToipa2.example.test
nsDS5ReplicaHost: ipa2.example.test
nsDS5ReplicaPort: 389
nsDS5ReplicaTransportInfo: LDAP
nsDS5ReplicaBindMethod: SASL/GSSAPI
"""

# rule id + why, "|"-separated — every one must fire on the weak demo server
_DEMO_EXPECT: List[Tuple[str, str]] = [
    (x.strip().split(" ", 1)[0], x.strip().split(" ", 1)[1]) for x in """
OIPA-001 allow_all enabled | OIPA-002 custom catch-all HBAC rule
OIPA-006 all users on ipaservers | OIPA-010 sudo all/all/all | OIPA-011 cmdcat all + hostcat all
OIPA-012 !authenticate with cmdcat all | OIPA-013 runas any user | OIPA-014 vim / less via sudo
OIPA-015 !env_reset | OIPA-016 root on ipaservers | OIPA-020 minlength 6 | OIPA-021 minlength 10 < 12
OIPA-022 minclasses 0 | OIPA-023 history 0 | OIPA-024 maxfail 0 | OIPA-025 maxfail 50 | OIPA-026 lockout 30s
OIPA-027 maxlife 0 / 3650 | OIPA-028 minlife 0 | OIPA-029 dictcheck False | OIPA-030 anonymous access on
OIPA-032 minssf 0 | OIPA-033 secure binds off | OIPA-034 passwordStorageScheme CLEAR
OIPA-036 unhashed-pw-switch on | OIPA-037 nsslapd-security off | OIPA-038 sslVersionMin TLS1.0
OIPA-039 nsSSL3Ciphers rc4 / 3des (folded LDIF line) | OIPA-040 audit log off | OIPA-042 unauthenticated binds
OIPA-043 DM scheme SSHA | OIPA-044 DM password in clear | OIPA-045 client renegotiation
OIPA-047 upgrade-hash off | OIPA-050 replication over LDAP/SIMPLE | OIPA-051 replication SIMPLE bind
OIPA-052 replication credentials in clear | OIPA-060 default group editors
OIPA-061 sudo rule → default group | OIPA-062 no default 2FA | OIPA-063 unconfined_u default
OIPA-064 search limit -1 | OIPA-067 AllowNThash
OIPA-068 KDC lockout disabled | OIPA-070 admins without OTP | OIPA-071 password never expires
OIPA-072 built-in admin | OIPA-074 user without pre-auth | OIPA-080 unconstrained delegation
OIPA-081 protocol transition | OIPA-082 svc no pre-auth | OIPA-090 CA→LDAP cleartext | OIPA-091 CS.cfg password
OIPA-092 SHA1withRSA | OIPA-093 signed audit off | OIPA-095 CRL disabled | OIPA-096 nonces off
OIPA-097 debug on | OIPA-098 1024-bit CA key | OIPA-099 FlatFileAuth | OIPA-100 SAN override, no auth
OIPA-101 requester subject | OIPA-102 unauthenticated profile | OIPA-103 5-year validity
OIPA-104 1024-bit keys allowed | OIPA-105 SHA1 allowed | OIPA-106 EE profile issues CA certs
OIPA-110 TLS 1.0/1.1 / SSLv3 | OIPA-111 RC4 / 3DES | OIPA-112 TLS compression | OIPA-113 NSS renegotiation
OIPA-114 mod_nss active | OIPA-116 no HTTPS rewrite | OIPA-117 agent without client cert | OIPA-120 12h session
OIPA-122 cookie w/o Secure | OIPA-125 xmlrpc over http | OIPA-126 remote ldap://
OIPA-127 debug | OIPA-128 developer mode | OIPA-130 zonesub ANY update policy | OIPA-131 transfer any
OIPA-140 cacert.p12 0644 | OIPA-141 ra-agent.key 0644 | OIPA-142 pin.txt 0644 | OIPA-143 DS key4.db 0644
OIPA-144 default.conf 0666 | OIPA-145 httpd.key 0640 | OIPA-146 ipa.keytab 0644 | OIPA-148 KDC stash 0640
OIPA-149 CS.cfg 0644
""".replace("\n", "|").split("|") if x.strip()]

_DEMO_EXPECT_PASS: List[str] = ["OIPA-005", "OIPA-031", "OIPA-048", "OIPA-069"]

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build(tmp: Path) -> Tuple[Bundle, Bundle]:
    w, h = tmp / "weak", tmp / "hard"
    for rel, (text, mode, _k) in _DEMO_WEAK.items():
        _demo_write(w / rel, text, mode)
    T = HARDENED_TEMPLATES
    hard_files = {
        "etc/ipa/default.conf": (T["default.conf"][1], 0o644),
        "etc/dirsrv/slapd-EXAMPLE-TEST/dse.ldif": (T["dse"][1] + _DEMO_HARD_AGMT, 0o600),
        "var/lib/pki/pki-tomcat/conf/ca/CS.cfg": (T["cscfg"][1], 0o660),
        "var/lib/pki/pki-tomcat/ca/profiles/ca/caIPAserviceCertHardened.cfg": (T["profile"][1], 0o660),
        "etc/httpd/conf.d/ssl.conf": (T["ssl.conf"][1], 0o644),
        "etc/httpd/conf.d/ipa.conf": (T["ipa.conf"][1], 0o644),
        "root/cacert.p12": ("DEMO-PLACEHOLDER\n", 0o600),
        "var/lib/ipa/ra-agent.key": ("DEMO-PLACEHOLDER\n", 0o440),
        "var/lib/ipa/private/httpd.key": ("DEMO-PLACEHOLDER\n", 0o600),
        "etc/dirsrv/slapd-EXAMPLE-TEST/pin.txt": ("DEMO-PLACEHOLDER\n", 0o600),
        "etc/dirsrv/slapd-EXAMPLE-TEST/key4.db": ("DEMO-PLACEHOLDER\n", 0o600),
        "etc/httpd/conf/ipa.keytab": ("DEMO-PLACEHOLDER\n", 0o600),
        "var/kerberos/krb5kdc/.k5.EXAMPLE.TEST": ("DEMO-PLACEHOLDER\n", 0o600),
    }
    for rel, (text, mode) in hard_files.items():
        _demo_write(h / rel, text, mode)
    for name, text in _DEMO_HARD_EXPORTS.items():
        _demo_write(h / "exports" / name, text, 0o600)
    bw = Bundle(Ctx(str(w)), "demo-weak (ipa1.example.test)")
    load_root(bw, bw.ctx.root or w)
    bw.add_dir(w / "exports")
    bh = Bundle(Ctx(str(h)), "demo-hardened (ipa1.example.test)")
    load_root(bh, bh.ctx.root or h)
    bh.add_dir(h / "exports")
    return bw, bh

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oipax-demo-"))
    rc = 0
    saved = dict(CONFIG)
    try:
        os.chmod(tmp, 0o700)
        CONFIG.update({k: v for k, v in _DEFAULT_CONFIG.items() if k not in ("save_dir", "clipboard")})
        bw, bh = _demo_build(tmp)
        res_w = audit_bundles([bw])
        res_h = audit_bundles([bh])
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        rw = res_w["reports"][0]
        got = {f["rule"] for f in rw["findings"]}
        section("weak IdM server — expected detections")
        for rid, why in _DEMO_EXPECT:
            if rid in got:
                ok(rid + "  detected — " + why)
            else:
                err(rid + "  MISSED   — " + why)
                missed.append(rid)
        if rw["score"]["grade"] != "F":
            err("weak server graded " + rw["score"]["grade"] + " (expected F)")
            missed.append("grade-weak")
        section("hardened IdM server — no medium/high/critical findings")
        rh = res_h["reports"][0]
        bad = [f for f in rh["findings"] if f["severity"] in ("critical", "high", "medium")]
        for f in bad:
            err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
        if bad:
            missed.append("hardened-fp")
        else:
            ok("hardened set clean (grade " + rh["score"]["grade"] + ", score " + str(rh["score"]["score"]) + ")")
        goth = {f["rule"] for f in rh["findings"]}
        for rid in _DEMO_EXPECT_PASS:
            if rid in goth:
                ok(rid + "  recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  not recognised — " + RULES[rid]["title"])
                missed.append(rid + "-pass")
        if "OIPA-194" in goth:
            err("hardened set reported missing inputs")
            missed.append("coverage")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    leaked = [s for s in _DEMO_SECRETS if s in txt]
                    if leaked:
                        raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — " + str(len(_DEMO_EXPECT)) + " expected detections present, hardened set clean.")
    finally:
        CONFIG.clear()
        CONFIG.update(saved)
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
