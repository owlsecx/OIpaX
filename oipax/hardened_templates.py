from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .finding_model import CATEGORIES, KINDS
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "ipa-commands": ("oipax-hardening.sh", """#!/bin/sh
# ── OIpaX hardened baseline — IdM policy commands (review before running) ──
ipa hbacrule-add idm-admins-ssh --desc="IdM admins → IdM servers via sshd"
ipa hbacrule-add-user idm-admins-ssh --groups=admins
ipa hbacrule-add-host idm-admins-ssh --hostgroups=ipaservers
ipa hbacrule-add-service idm-admins-ssh --hbacsvcs=sshd
ipa hbactest --user=admin --host="$(hostname -f)" --service=sshd --rules=idm-admins-ssh
ipa hbacrule-disable allow_all
ipa pwpolicy-mod --minlength=14 --minclasses=3 --history=12 --maxlife=365 --minlife=1 \\
                 --maxfail=6 --failinterval=60 --lockouttime=600
ipa pwpolicy-mod --dictcheck=True --usercheck=True --maxrepeat=3 --maxsequence=4   # IPA >= 4.9
ipa config-mod --defaultgroup=ipausers --user-auth-type=otp --pwdexpnotify=7 \\
               --searchrecordslimit=100 --searchtimelimit=2 \\
               --ipaselinuxusermapdefault='user_u:s0'
ipa otptoken-add --owner=admin --type=totp
ipa user-mod admin --user-auth-type=otp
# Services: no unconstrained delegation, pre-auth required
# ipa service-mod SVC --ok-as-delegate=false --ok-to-auth-as-delegate=false --requires-pre-auth=true
# DNS: self-updates only
# ipa dnszone-mod ZONE --dynamic-update=TRUE --update-policy="grant REALM krb5-self * A; grant REALM krb5-self * AAAA; grant REALM krb5-self * SSHFP;" --allow-transfer="none;"
"""),
    "default.conf": ("default.conf", """# ── OIpaX hardened baseline — /etc/ipa/default.conf (IdM server) ──
[global]
basedn = dc=example,dc=test
realm = EXAMPLE.TEST
domain = example.test
server = ipa1.example.test
host = ipa1.example.test
xmlrpc_uri = https://ipa1.example.test/ipa/xml
ldap_uri = ldapi://%2fvar%2frun%2fslapd-EXAMPLE-TEST.socket
enable_ra = True
ra_plugin = dogtag
dogtag_version = 10
mode = production
session_auth_duration = 20 minutes
session_duration_type = from_start
"""),
    "dse": ("dse-hardening.ldif", """# ── OIpaX hardened baseline — 389-DS cn=config excerpt (apply with dsconf / ldapmodify) ──
dn: cn=config
objectClass: top
objectClass: extensibleObject
objectClass: nsslapdConfig
cn: config
nsslapd-allow-anonymous-access: rootdse
nsslapd-minssf: 56
nsslapd-require-secure-binds: on
nsslapd-security: on
nsslapd-allow-unauthenticated-binds: off
passwordStorageScheme: PBKDF2-SHA512
nsslapd-rootpwstoragescheme: PBKDF2-SHA512
nsslapd-rootpw: {PBKDF2-SHA512}10000$set-with-dsconf-directory_manager-password-change
nsslapd-unhashed-pw-switch: off
nsslapd-enable-upgrade-hash: on
nsslapd-accesslog-logging-enabled: on
nsslapd-auditlog-logging-enabled: on
nsslapd-auditfaillog-logging-enabled: on

dn: cn=encryption,cn=config
objectClass: top
objectClass: nsEncryptionConfig
cn: encryption
sslVersionMin: TLS1.2
nsTLSAllowClientRenegotiation: off
nsSSLClientAuth: allowed
"""),
    "cscfg": ("CS.cfg-hardening.txt", """# ── OIpaX hardened baseline — Dogtag CS.cfg keys (stop pki-tomcatd before editing) ──
cs.type=CA
instanceId=pki-tomcat
internaldb.ldapconn.host=ipa1.example.test
internaldb.ldapconn.port=636
internaldb.ldapconn.secureConn=true
internaldb.ldapauth.authtype=SslClientAuth
internaldb.ldapauth.clientCertNickname=subsystemCert cert-pki-ca
ca.signing.defaultSigningAlgorithm=SHA256withRSA
ca.signing.keysize=3072
ca.crl.MasterCRL.enable=true
ca.crl.MasterCRL.signingAlgorithm=SHA256withRSA
ca.ocsp_signing.defaultSigningAlgorithm=SHA256withRSA
ca.enableNonces=true
log.instance.SignedAudit.enable=true
log.instance.SignedAudit.logSigning=true
debug.enabled=false
"""),
    "profile": ("caIPAserviceCert-hardened.cfg", """# ── OIpaX hardened baseline — end-entity service profile (ipa certprofile-import) ──
profileId=caIPAserviceCertHardened
classId=caEnrollImpl
desc=Service certificate, RA-authenticated, 2-year, SHA-256
visible=false
enable=true
enableBy=ipara
auth.instance_id=raCertAuth
name=IPA-RA Agent-Authenticated Server Certificate Enrollment
input.list=i1,i2
input.i1.class_id=certReqInputImpl
input.i2.class_id=submitterInfoInputImpl
output.list=o1
output.o1.class_id=certOutputImpl
policyset.list=serverCertSet
policyset.serverCertSet.list=1,2,3,4,5,6
policyset.serverCertSet.1.constraint.class_id=subjectNameConstraintImpl
policyset.serverCertSet.1.constraint.params.pattern=CN=[^,]+,.+
policyset.serverCertSet.1.default.class_id=subjectNameDefaultImpl
policyset.serverCertSet.1.default.params.name=CN=$request.req_subject_name.cn$, O=EXAMPLE.TEST
policyset.serverCertSet.2.constraint.class_id=validityConstraintImpl
policyset.serverCertSet.2.constraint.params.range=740
policyset.serverCertSet.2.default.class_id=validityDefaultImpl
policyset.serverCertSet.2.default.params.range=731
policyset.serverCertSet.3.constraint.class_id=keyConstraintImpl
policyset.serverCertSet.3.constraint.params.keyType=RSA
policyset.serverCertSet.3.constraint.params.keyParameters=2048,3072,4096
policyset.serverCertSet.3.default.class_id=userKeyDefaultImpl
policyset.serverCertSet.4.constraint.class_id=noConstraintImpl
policyset.serverCertSet.4.default.class_id=basicConstraintsExtDefaultImpl
policyset.serverCertSet.4.default.params.basicConstraintsIsCA=false
policyset.serverCertSet.5.constraint.class_id=signingAlgConstraintImpl
policyset.serverCertSet.5.constraint.params.signingAlgsAllowed=SHA256withRSA,SHA384withRSA,SHA512withRSA,SHA256withEC,SHA384withEC
policyset.serverCertSet.5.default.class_id=signingAlgDefaultImpl
policyset.serverCertSet.5.default.params.signingAlg=-
policyset.serverCertSet.6.constraint.class_id=noConstraintImpl
policyset.serverCertSet.6.default.class_id=userExtensionDefaultImpl
policyset.serverCertSet.6.default.params.userExtOID=2.5.29.17
"""),
    "ssl.conf": ("ssl.conf-ipa-hardened", """# ── OIpaX hardened baseline — /etc/httpd/conf.d/ssl.conf (IPA vhost TLS parts) ──
Listen 443 https
<VirtualHost _default_:443>
SSLEngine on
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite PROFILE=SYSTEM
SSLProxyCipherSuite PROFILE=SYSTEM
SSLCompression off
SSLCertificateFile /var/lib/ipa/certs/httpd.crt
SSLCertificateKeyFile /var/lib/ipa/private/httpd.key
SSLCACertificateFile /etc/ipa/ca.crt
</VirtualHost>
"""),
    "ipa.conf": ("ipa.conf-hardened-excerpt", """# ── OIpaX hardened baseline — IPA-specific httpd parts (ipa.conf / ipa-rewrite.conf / ipa-pki-proxy.conf) ──
RewriteEngine on
RewriteCond %{SERVER_PORT}  !^443$
RewriteRule ^/ipa/(.*)      https://ipa1.example.test/ipa/$1 [L,R=301,NC]
<Location "/ipa">
  AuthType GSSAPI
  GssapiUseS4U2Proxy on
  Session On
  SessionCookieName ipa_session path=/ipa;httponly;secure;
  SessionMaxAge 1200
</Location>
<LocationMatch "^/ca/agent|^/ca/admin|^/kra/agent|^/kra/admin">
  SSLOptions +StdEnvVars +ExportCertData +StrictRequire +OptRenegotiate
  SSLVerifyClient require
  ProxyPassMatch ajp://localhost:8009 secret=<masked-in-file>
</LocationMatch>
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OIPA-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  input       : " + KINDS.get(r["source"], r["source"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
