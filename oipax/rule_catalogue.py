from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY
from .knowledge_base import scrub

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, src: str = "") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "source": src or cat}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── HBAC ────────────────────────────────────────────────────
    _rule('OIPA-001', 'hbac', 'critical', 'HBAC rule allow_all is enabled', 'CWE-284', 'T1078.002',
          'The built-in allow_all rule grants every IdM user access to every enrolled host through every PAM'
          ' service. Host-based access control is effectively switched off: any compromised account can log on to'
          ' any server, including the IdM servers themselves.',
          'Create scoped HBAC rules (user group → host group → service), test them with `ipa hbactest`, then run'
          ' `ipa hbacrule-disable allow_all`.'),
    _rule('OIPA-002', 'hbac', 'high', 'HBAC rule grants all users access to all hosts', 'CWE-284', 'T1078.002',
          'A custom HBAC rule has usercategory=all and hostcategory=all. It is functionally equivalent to allow_all'
          ' for the services it covers and silently defeats the purpose of disabling allow_all.',
          'Replace usercategory/hostcategory "all" with explicit user groups and host groups: `ipa hbacrule-mod'
          ' RULE --usercat= --hostcat=` and add members.'),
    _rule('OIPA-003', 'hbac', 'medium', 'HBAC rule grants all users every service on its hosts', 'CWE-284', 'T1021.004',
          'usercategory=all combined with servicecategory=all lets every user reach the hosts in this rule via'
          ' sshd, su, sudo, ftp and any other PAM service.',
          'Scope the rule to the user groups that need access and to the services they need (e.g. sshd only).'),
    _rule('OIPA-005', 'hbac', 'pass', 'allow_all HBAC rule is disabled', '', '',
          'Default-deny host based access control is in effect.',
          '—'),
    _rule('OIPA-006', 'hbac', 'high', 'Broad HBAC access to the IdM servers (ipaservers)', 'CWE-284', 'T1078.002',
          'A rule targets the ipaservers host group (the IdM / CA / KDC servers) for all users or for the default'
          ' all-users group. Interactive logons on identity servers expose Kerberos keys, the CA and 389-DS.',
          'Restrict logons on IdM servers to a dedicated admin group and to sshd only.'),
    # ── sudo ────────────────────────────────────────────────────
    _rule('OIPA-010', 'sudo', 'critical', 'sudo rule: any user, any host, any command', 'CWE-250', 'T1548.003',
          'usercategory=all, hostcategory=all and cmdcategory=all — every IdM user is root on every enrolled host'
          ' that consumes IdM sudo rules through SSSD.',
          'Disable the rule now (`ipa sudorule-disable RULE`) and replace it with rules scoped to admin groups,'
          ' host groups and explicit command groups.'),
    _rule('OIPA-011', 'sudo', 'high', 'sudo rule grants all commands to a broad population', 'CWE-250', 'T1548.003',
          'cmdcategory=all is combined with usercategory=all or hostcategory=all, giving unrestricted root to a'
          ' very large set of users or hosts.',
          'Restrict commands with sudo command groups and scope users/hosts with groups.'),
    _rule('OIPA-012', 'sudo', 'high', 'Passwordless (!authenticate) sudo with all commands', 'CWE-306', 'T1548.003',
          'The rule carries the sudo option !authenticate (NOPASSWD) together with cmdcategory=all. A stolen'
          ' session or SSH key yields root without knowledge of the password.',
          "Remove the option (`ipa sudorule-remove-option RULE --sudooption='!authenticate'`) or restrict the"
          ' command list.'),
    _rule('OIPA-013', 'sudo', 'medium', 'sudo rule may run as any user', 'CWE-269', 'T1548.003',
          'ipasudorunasusercategory=all lets members run the allowed commands as any target account, including'
          ' service accounts that own keys and databases.',
          'Set an explicit RunAs user (`ipa sudorule-add-runasuser`) instead of category all.'),
    _rule('OIPA-014', 'sudo', 'medium', 'sudo rule allows commands with shell escape', 'CWE-78', 'T1548.003',
          'Allowed commands include shells, editors, pagers or interpreters (bash, vi, less, find, python …) that'
          ' trivially spawn a root shell, so the rule is equivalent to ALL.',
          'Replace them with wrappers or sudoedit; never allow interpreters or editors via sudo.'),
    _rule('OIPA-015', 'sudo', 'medium', 'sudo rule weakens the environment sanitising', 'CWE-426', 'T1574.006',
          'Options such as !env_reset, setenv or env_keep+=LD_* allow callers to inject LD_PRELOAD / PATH and'
          ' hijack the privileged command.',
          'Remove the option; keep env_reset and secure_path defaults.'),
    _rule('OIPA-016', 'sudo', 'high', 'Unrestricted sudo on the IdM servers', 'CWE-250', 'T1548.003',
          'A rule with cmdcategory=all applies to the ipaservers host group. Root on an IdM server is equivalent to'
          ' owning the realm (KDC master key, CA signing key, Directory Manager).',
          'Limit root on IdM servers to break-glass accounts outside of IdM-managed sudo.'),
    # ── password policy ─────────────────────────────────────────
    _rule('OIPA-020', 'pwpolicy', 'high', 'Minimum password length below 8', 'CWE-521', 'T1110.001',
          'krbPwdMinLength is below 8 characters. Short passwords fall quickly to online guessing and to offline'
          ' cracking of Kerberos AS-REQ/AS-REP material.',
          '`ipa pwpolicy-mod --minlength=14` (global_policy and every group policy).'),
    _rule('OIPA-021', 'pwpolicy', 'medium', 'Minimum password length below the recommended baseline', 'CWE-521', 'T1110.001',
          'krbPwdMinLength is below the configured baseline (default 12, NIST SP 800-63B / CIS recommend ≥ 14 for'
          ' privileged users).',
          '`ipa pwpolicy-mod --minlength=14`.'),
    _rule('OIPA-022', 'pwpolicy', 'medium', 'Too few required character classes', 'CWE-521', 'T1110.002',
          'krbPwdMinDiffChars (character classes) is below the baseline, so all-lower-case dictionary words are'
          ' accepted.',
          '`ipa pwpolicy-mod --minclasses=3` (or enable --dictcheck/--usercheck on IPA ≥ 4.9).'),
    _rule('OIPA-023', 'pwpolicy', 'low', 'Short password history', 'CWE-262', 'T1110.004',
          'krbPwdHistoryLength is below the baseline; users can alternate between a few known passwords, which'
          ' helps credential-stuffing with old leaks.',
          '`ipa pwpolicy-mod --history=12`.'),
    _rule('OIPA-024', 'pwpolicy', 'high', 'Account lockout disabled (maxfail = 0)', 'CWE-307', 'T1110.001',
          'krbPwdMaxFailure is 0 — the KDC and 389-DS never lock an account, allowing unlimited online password'
          ' guessing / spraying against kinit and LDAP binds.',
          '`ipa pwpolicy-mod --maxfail=6 --failinterval=60 --lockouttime=600`.'),
    _rule('OIPA-025', 'pwpolicy', 'medium', 'Lockout threshold too high', 'CWE-307', 'T1110.003',
          'krbPwdMaxFailure is above the baseline; password spraying can try many candidates per account per'
          ' interval.',
          'Lower --maxfail (6 is the IdM default).'),
    _rule('OIPA-026', 'pwpolicy', 'low', 'Lockout duration or failure window too short', 'CWE-307', 'T1110.001',
          'A lockout of only a few seconds/minutes or a very short failure-count interval gives little protection'
          ' against automated guessing.',
          '`ipa pwpolicy-mod --lockouttime=600 --failinterval=60` (lockouttime 0 = until unlocked).'),
    _rule('OIPA-027', 'pwpolicy', 'medium', 'Password maximum lifetime too long or unlimited', 'CWE-262', 'T1078',
          'krbMaxPwdLife is above the baseline (or 0 / unlimited). Compromised passwords stay valid indefinitely;'
          ' IdM also uses it to compute krbPasswordExpiration for new passwords.',
          '`ipa pwpolicy-mod --maxlife=365` (or shorter for privileged groups).'),
    _rule('OIPA-028', 'pwpolicy', 'low', 'Minimum password lifetime is 0', 'CWE-262', 'T1110.004',
          'With krbMinPwdLife 0 a user can change the password repeatedly in one session and cycle back to the old'
          ' one, defeating the history setting.',
          '`ipa pwpolicy-mod --minlife=1`.'),
    _rule('OIPA-029', 'pwpolicy', 'low', 'Dictionary / user-name checks disabled', 'CWE-521', 'T1110.002',
          'IPA ≥ 4.9 offers --dictcheck and --usercheck (libpwquality); they are explicitly disabled.',
          '`ipa pwpolicy-mod --dictcheck=True --usercheck=True --maxrepeat=3 --maxsequence=4`.'),
    # ── 389-DS cn=config ────────────────────────────────────────
    _rule('OIPA-030', 'ds', 'high', 'Anonymous access to the directory allowed', 'CWE-306', 'T1087.002',
          'nsslapd-allow-anonymous-access is "on" (also the 389-DS default when the attribute is absent).'
          ' Unauthenticated clients can enumerate users, groups, hosts, sudo and HBAC rules.',
          'Set nsslapd-allow-anonymous-access: rootdse (`dsconf INSTANCE config replace'
          ' nsslapd-allow-anonymous-access=rootdse`).', 'dse'),
    _rule('OIPA-031', 'ds', 'pass', 'Anonymous access limited to the root DSE', '', '',
          'nsslapd-allow-anonymous-access is rootdse.',
          '—', 'dse'),
    _rule('OIPA-032', 'dstls', 'medium', 'nsslapd-minssf is 0 (cleartext LDAP operations allowed)', 'CWE-319', 'T1040',
          'No minimum security strength factor is enforced, so binds and searches over plain ldap://:389 are'
          ' accepted without TLS or SASL integrity/confidentiality.',
          'Set nsslapd-minssf: 56 (and keep ldapi:// for local tools).', 'dse'),
    _rule('OIPA-033', 'dstls', 'high', 'Simple binds without TLS are permitted', 'CWE-523', 'T1040',
          'nsslapd-require-secure-binds is off — passwords (including Directory Manager) may be sent in the clear'
          ' over port 389.',
          'Set nsslapd-require-secure-binds: on.', 'dse'),
    _rule('OIPA-034', 'ds', 'critical', 'Passwords stored in clear text (passwordStorageScheme CLEAR)', 'CWE-256', 'T1003',
          'userPassword is stored unhashed. Any reader of the database, an LDIF export, a backup or a replica'
          ' obtains every user password.',
          'Set passwordStorageScheme: PBKDF2-SHA512 and force password resets.', 'dse'),
    _rule('OIPA-035', 'ds', 'high', 'Weak password storage scheme', 'CWE-916', 'T1110.002',
          'passwordStorageScheme uses a fast, unsalted or salted single-round hash (SHA/SSHA/MD5/CRYPT …) that is'
          ' cracked at billions of guesses per second on a GPU.',
          'Use PBKDF2-SHA512 (or PBKDF2_SHA256); enable nsslapd-enable-upgrade-hash: on.', 'dse'),
    _rule('OIPA-036', 'ds', 'high', 'Unhashed passwords kept (nsslapd-unhashed-pw-switch on)', 'CWE-256', 'T1003',
          'The cleartext password of every bind/change is written to the replication changelog as'
          ' unhashed#user#password. It ends up in changelog files and backups.',
          'Set nsslapd-unhashed-pw-switch: off (nolog only if a winsync agreement really requires it).', 'dse'),
    _rule('OIPA-037', 'dstls', 'critical', 'TLS disabled on 389-DS (nsslapd-security off)', 'CWE-319', 'T1040',
          'LDAPS and StartTLS are unavailable; every LDAP client, SSSD and replica traffic relies on cleartext or'
          ' SASL only.',
          'Set nsslapd-security: on with the IdM-issued Server-Cert in the NSS DB.', 'dse'),
    _rule('OIPA-038', 'dstls', 'high', '389-DS accepts TLS versions below 1.2', 'CWE-327', 'T1557',
          'sslVersionMin is TLS1.0/TLS1.1/SSL3 (or legacy nsSSL3/nsTLS1 switches are on), allowing protocol'
          ' downgrade and legacy cipher attacks.',
          'cn=encryption,cn=config: sslVersionMin: TLS1.2, remove nsSSL3: on.', 'dse'),
    _rule('OIPA-039', 'dstls', 'high', 'Weak ciphers enabled on 389-DS', 'CWE-327', 'T1557',
          'nsSSL3Ciphers enables RC4, DES/3DES, NULL, EXPORT or MD5 suites.',
          'Remove nsSSL3Ciphers (use the system crypto policy) or set "-all,+TLS_AES_256_GCM_SHA384,…".', 'dse'),
    _rule('OIPA-040', 'ds', 'medium', '389-DS audit log disabled', 'CWE-778', 'T1562',
          'nsslapd-auditlog-logging-enabled is off (default). Changes to users, groups, ACIs, HBAC/sudo rules and'
          ' cn=config leave no record for incident response.',
          'Set nsslapd-auditlog-logging-enabled: on and ship the log to a SIEM.', 'dse'),
    _rule('OIPA-041', 'ds', 'medium', '389-DS access log disabled', 'CWE-778', 'T1562',
          'nsslapd-accesslog-logging-enabled is off: binds, searches and failed authentications are not logged.',
          'Set nsslapd-accesslog-logging-enabled: on.', 'dse'),
    _rule('OIPA-042', 'ds', 'medium', 'Unauthenticated binds allowed', 'CWE-287', 'T1078',
          'nsslapd-allow-unauthenticated-binds is on: a bind with a DN and empty password succeeds as anonymous,'
          ' which buggy applications treat as a successful login.',
          'Set nsslapd-allow-unauthenticated-binds: off.', 'dse'),
    _rule('OIPA-043', 'ds', 'high', 'Weak Directory Manager password scheme', 'CWE-916', 'T1110.002',
          'nsslapd-rootpwstoragescheme (or the prefix of nsslapd-rootpw) is a fast hash. The Directory Manager hash'
          ' is in dse.ldif and its backups.',
          'Reset the DM password with `dsconf` after setting nsslapd-rootpwstoragescheme: PBKDF2-SHA512.', 'dse'),
    _rule('OIPA-044', 'ds', 'critical', 'Directory Manager password stored in clear text', 'CWE-256', 'T1552.001',
          'nsslapd-rootpw is not hashed — whoever reads dse.ldif (or a backup) is Directory Manager, with full'
          ' control over IdM, its CA and Kerberos keys.',
          'Rotate the Directory Manager password immediately with a PBKDF2 scheme.', 'dse'),
    _rule('OIPA-045', 'dstls', 'medium', 'TLS client-initiated renegotiation allowed', 'CWE-310', 'T1499',
          'nsTLSAllowClientRenegotiation: on enables client renegotiation (DoS amplification, legacy attacks).',
          'Set nsTLSAllowClientRenegotiation: off.', 'dse'),
    _rule('OIPA-046', 'ds', 'low', 'Audit-fail log disabled', 'CWE-778', 'T1562',
          'Failed modify attempts (privilege probing) are not recorded.',
          'Set nsslapd-auditfaillog-logging-enabled: on.', 'dse'),
    _rule('OIPA-047', 'ds', 'medium', 'Password hash upgrade on bind disabled', 'CWE-916', 'T1110.002',
          'nsslapd-enable-upgrade-hash: off keeps legacy weak hashes forever instead of re-hashing on bind.',
          'Set nsslapd-enable-upgrade-hash: on.', 'dse'),
    _rule('OIPA-048', 'dstls', 'pass', '389-DS enforces TLS and secure binds', '', '',
          'nsslapd-security on, nsslapd-minssf ≥ 56 and nsslapd-require-secure-binds on.',
          '—', 'dse'),
    _rule('OIPA-049', 'ds', 'info', 'dse.ldif has no cn=config entry', '', '',
          'The file does not look like a complete 389-DS dse.ldif; cn=config checks were skipped.',
          'Provide /etc/dirsrv/slapd-INSTANCE/dse.ldif.', 'dse'),
    # ── replication ─────────────────────────────────────────────
    _rule('OIPA-050', 'replication', 'high', 'Replication agreement without TLS', 'CWE-319', 'T1040',
          'nsDS5ReplicaTransportInfo is LDAP and the bind method is not SASL/GSSAPI, so replicated entries —'
          ' including password hashes and Kerberos keys — travel in cleartext.',
          'Use nsDS5ReplicaTransportInfo: StartTLS/LDAPS or SASL/GSSAPI (IdM default); recreate with'
          ' `ipa-replica-manage`.', 'dse'),
    _rule('OIPA-051', 'replication', 'medium', 'Replication agreement uses SIMPLE bind', 'CWE-287', 'T1078',
          'A static replication manager DN/password is used instead of Kerberos (SASL/GSSAPI) or certificate'
          ' authentication.',
          'Use nsDS5ReplicaBindMethod: SASL/GSSAPI or SSLCLIENTAUTH.', 'dse'),
    _rule('OIPA-052', 'replication', 'critical', 'Replication credentials stored unencrypted', 'CWE-260', 'T1552.001',
          'nsDS5ReplicaCredentials is not in the encrypted {AES-…} form; the replication manager password can be'
          ' read from dse.ldif.',
          'Rotate the credential; 389-DS re-encrypts it when set through LDAP.', 'dse'),
    # ── ipa config ──────────────────────────────────────────────
    _rule('OIPA-060', 'ipaconfig', 'high', 'Default primary group is a privileged group', 'CWE-269', 'T1078.002',
          'ipaDefaultPrimaryGroup points at a privileged group; every newly created user inherits its privileges.',
          '`ipa config-mod --defaultgroup=ipausers`.', 'config'),
    _rule('OIPA-061', 'ipaconfig', 'medium', 'Rule grants access to the default all-users group', 'CWE-284', 'T1078.002',
          'An HBAC or sudo rule references the default primary group (ipausers by default). Every user is'
          ' automatically a member, so the rule applies to everyone.',
          'Use dedicated, explicitly managed groups in HBAC and sudo rules.', 'hbac'),
    _rule('OIPA-062', 'ipaconfig', 'high', 'No strong default user authentication type (no OTP / 2FA)', 'CWE-308', 'T1110',
          'ipaUserAuthType is empty or "password" only, so every account — including admins — authenticates with a'
          ' single factor.',
          '`ipa config-mod --user-auth-type=otp` (or radius/idp/passkey), at least for admin groups via per-user'
          ' settings.', 'config'),
    _rule('OIPA-063', 'ipaconfig', 'medium', 'Default SELinux user is unconfined_u', 'CWE-250', 'T1068',
          'ipaSELinuxUserMapDefault maps every user without a specific SELinux user map to unconfined_u.',
          '`ipa config-mod --ipaselinuxusermapdefault=user_u:s0` and add maps for admins (staff_u).', 'config'),
    _rule('OIPA-064', 'ipaconfig', 'low', 'Unlimited search size / time limit', 'CWE-770', 'T1087.002',
          'ipaSearchRecordsLimit / ipaSearchTimeLimit of -1 or 0 lets any user dump the whole directory in one API'
          ' call.',
          '`ipa config-mod --searchrecordslimit=100 --searchtimelimit=2`.', 'config'),
    _rule('OIPA-066', 'ipaconfig', 'low', 'Password allowed alongside OTP (2FA optional)', 'CWE-308', 'T1110',
          'ipaUserAuthType contains "password" together with otp/radius/idp. Users may skip the second factor.',
          'Remove "password" from the type list for privileged users.', 'config'),
    _rule('OIPA-067', 'ipaconfig', 'medium', 'NT hashes generated (AllowNThash)', 'CWE-916', 'T1550.002',
          'ipaConfigString contains AllowNThash: unsalted MD4 NT hashes are stored for every password change and'
          ' enable pass-the-hash.',
          'Remove AllowNThash unless an AD trust / Samba file service really requires it.', 'config'),
    _rule('OIPA-068', 'ipaconfig', 'high', 'KDC lockout disabled (KDC:Disable Lockout)', 'CWE-307', 'T1110.001',
          'ipaConfigString contains "KDC:Disable Lockout": the KDC ignores password-policy lockout, so Kerberos'
          ' password guessing is unlimited.',
          'Remove the string: `ipa config-mod --ipaconfigstring=…` without "KDC:Disable Lockout".', 'config'),
    _rule('OIPA-069', 'ipaconfig', 'pass', 'Second factor enforced by default', '', '',
          'Default user authentication types exclude a password-only login.',
          '—', 'config'),
    # ── users ───────────────────────────────────────────────────
    _rule('OIPA-070', 'users', 'high', 'Administrator account without 2FA', 'CWE-308', 'T1078.002',
          'An enabled member of "admins" (or the built-in admin) authenticates with a password only — neither the'
          ' account nor the global default requires OTP / RADIUS / IdP / passkey.',
          '`ipa user-mod USER --user-auth-type=otp` and enrol a token (`ipa otptoken-add`).'),
    _rule('OIPA-071', 'users', 'medium', 'User password never expires', 'CWE-262', 'T1078',
          'krbPasswordExpiration is absent or set to a far-future date (2037/2038/9999) — typical for service'
          ' accounts with static passwords.',
          'Use keytabs/certificates for services; `ipa user-mod USER --password-expiration=…` for humans.'),
    _rule('OIPA-072', 'users', 'low', 'Built-in admin account in daily use', 'CWE-1391', 'T1078.001',
          'The well-known "admin" account is enabled. It is the first target of password spraying.',
          'Use personal admin accounts in the admins group; protect admin with OTP and a long random password.'),
    _rule('OIPA-073', 'users', 'medium', 'Too many members in the admins group', 'CWE-269', 'T1078.002',
          'More enabled users are in "admins" than the configured maximum; prefer delegated roles/privileges.',
          'Move operators to RBAC roles (`ipa role-*`) and keep admins minimal.'),
    _rule('OIPA-074', 'users', 'high', 'User does not require Kerberos pre-authentication', 'CWE-287', 'T1558.004',
          'krbTicketFlags lacks REQUIRES_PRE_AUTH for a user — AS-REP roasting yields crackable material without'
          ' any credentials.',
          '`ipa user-mod USER --setattr krbticketflags=128` (requires pre-auth).'),
    # ── services ────────────────────────────────────────────────
    _rule('OIPA-080', 'services', 'high', 'Service trusted for unconstrained delegation', 'CWE-269', 'T1558',
          'ipaKrbOkAsDelegate (ok_as_delegate) lets clients forward their TGT to this service; whoever controls the'
          ' service can impersonate every user that authenticates to it.',
          '`ipa service-mod SVC --ok-as-delegate=false`; use constrained delegation (servicedelegationrule).'),
    _rule('OIPA-081', 'services', 'medium', 'Service may use protocol transition (S4U2Self)', 'CWE-269', 'T1558',
          'ipaKrbOkToAuthAsDelegate allows the service to obtain tickets for any user without their credentials.',
          'Disable unless required; restrict targets with servicedelegationrule/target.'),
    _rule('OIPA-082', 'services', 'high', 'Service does not require pre-authentication', 'CWE-287', 'T1558.004',
          'ipaKrbRequiresPreAuth is false — AS-REP / Kerberoast style offline attacks against the service key.',
          '`ipa service-mod SVC --requires-pre-auth=true`.'),
    # ── Dogtag CS.cfg ───────────────────────────────────────────
    _rule('OIPA-090', 'dogtag', 'high', 'CA → LDAP connection without TLS', 'CWE-319', 'T1040',
          'internaldb.ldapconn.secureConn=false — the CA reads and writes its database (requests, certs, users)'
          ' over cleartext LDAP.',
          'Set internaldb.ldapconn.secureConn=true and port 636 (or client-cert auth to ldapi/ldaps).', 'cscfg'),
    _rule('OIPA-091', 'dogtag', 'critical', 'Clear-text password in CS.cfg', 'CWE-260', 'T1552.001',
          'A *.password key holds a plain value; CS.cfg is copied into backups and support archives.',
          'Move secrets to password.conf (0600 pkiuser) or switch internaldb to client-cert authentication.', 'cscfg'),
    _rule('OIPA-092', 'dogtag', 'high', 'CA signs with SHA-1 / MD5', 'CWE-328', 'T1649',
          'ca.signing / CRL / OCSP signing algorithm uses SHA-1 or MD5 — chosen-prefix collisions allow forged'
          ' certificates.',
          'Set *.defaultSigningAlgorithm=SHA256withRSA (or stronger) and renew the CA.', 'cscfg'),
    _rule('OIPA-093', 'dogtag', 'medium', 'Dogtag signed audit log disabled', 'CWE-778', 'T1562',
          'log.instance.SignedAudit.enable=false — certificate issuance and agent actions are not audited.',
          'Set log.instance.SignedAudit.enable=true.', 'cscfg'),
    _rule('OIPA-095', 'dogtag', 'medium', 'Master CRL generation disabled', 'CWE-299', 'T1649',
          'ca.crl.MasterCRL.enable=false on this CA — revoked certificates keep being accepted by relying parties'
          ' that use CRLs (only valid on non-CRL-master replicas).',
          'Enable on the CRL generation master: `ipa-crlgen-manage enable`.', 'cscfg'),
    _rule('OIPA-096', 'dogtag', 'medium', 'Request nonces disabled', 'CWE-352', 'T1185',
          'ca.enableNonces=false weakens protection of agent actions against CSRF/replay.',
          'Set ca.enableNonces=true.', 'cscfg'),
    _rule('OIPA-097', 'dogtag', 'low', 'Dogtag debug logging enabled', 'CWE-532', 'T1005',
          'debug.enabled=true / verbose levels write request contents and internal state to the debug log.',
          'Set debug.enabled=false (or debug.level ≥ 10) in production.', 'cscfg'),
    _rule('OIPA-098', 'dogtag', 'high', 'CA signing key smaller than 2048 bits', 'CWE-326', 'T1649',
          'The configured CA signing key size is below 2048 bits.',
          'Renew the CA with a 3072/4096-bit key (`ipa-cacert-manage renew`).', 'cscfg'),
    _rule('OIPA-099', 'dogtag', 'medium', 'Password-based enrolment authenticator registered', 'CWE-287', 'T1649',
          'A UidPwdDirAuth / FlatFileAuth / UdnPwdDirAuth instance exists: profiles bound to it issue certificates'
          ' to anyone with a directory password (or entry in a flat file) instead of the IPA RA.',
          'Remove the auths.instance.* entry unless a reviewed workflow depends on it.', 'cscfg'),
    # ── profiles ────────────────────────────────────────────────
    _rule('OIPA-100', 'profiles', 'critical', 'Profile copies requester-supplied SAN without RA validation', 'CWE-295', 'T1649',
          'The profile copies the subjectAltName from the CSR (userExtensionDefaultImpl 2.5.29.17 /'
          ' subjectAltNameExtInput / $request$ patterns) and is not bound to the IPA RA (raCertAuth). Any enrolling'
          ' party can request a certificate for another host or a user principal (ESC-6 style).',
          'Bind the profile to auth.instance_id=raCertAuth (IPA validates SANs), or generate the SAN server-side'
          ' from $request.auth_token$.', 'profile'),
    _rule('OIPA-101', 'profiles', 'high', 'Requester controls the subject DN', 'CWE-295', 'T1649',
          'userSubjectNameDefaultImpl takes the subject from the CSR in a profile not protected by the IPA RA.',
          'Use subjectNameDefaultImpl with a server-side pattern (CN=$request.req_subject_name.cn$, O=REALM) behind'
          ' raCertAuth.', 'profile'),
    _rule('OIPA-102', 'profiles', 'high', 'Enabled profile without authentication', 'CWE-306', 'T1649',
          'The profile is enabled and visible with an empty auth.instance_id — end-entity requests are queued (or'
          ' auto-approved) without authenticating the requester.',
          'Set auth.instance_id=raCertAuth or disable the profile (`ipa certprofile-mod --store`/pki).', 'profile'),
    _rule('OIPA-103', 'profiles', 'medium', 'Certificate validity too long', 'CWE-298', 'T1649',
          'The validity range exceeds the baseline (825 days by default; public CAs are at 398).',
          'Lower validityDefaultImpl / validityConstraintImpl range (e.g. 730 days, certmonger renews).', 'profile'),
    _rule('OIPA-104', 'profiles', 'medium', 'Profile accepts RSA keys below 2048 bits', 'CWE-326', 'T1600',
          'keyConstraintImpl keyParameters allow 512/1024-bit keys.',
          'Set keyParameters=2048,3072,4096 (and nistp256,nistp384 for EC).', 'profile'),
    _rule('OIPA-105', 'profiles', 'medium', 'Profile allows SHA-1 / MD5 signatures', 'CWE-328', 'T1649',
          'signingAlgsAllowed / signingAlg includes SHA1withRSA or MD5withRSA.',
          'Allow only SHA256withRSA/SHA384withRSA/SHA512withRSA (and ECDSA/PSS equivalents).', 'profile'),
    _rule('OIPA-106', 'profiles', 'high', 'End-entity profile issues CA certificates', 'CWE-295', 'T1649',
          'basicConstraintsIsCA=true in a profile that is not a CA-signing profile: holders can mint trusted'
          ' certificates for any name.',
          'Set policyset.*.default.params.basicConstraintsIsCA=false in end-entity profiles.', 'profile'),
    _rule('OIPA-107', 'profiles', 'low', 'Profile copies CSR SAN (relies on IPA validation)', 'CWE-295', 'T1649',
          'The SAN is copied from the CSR but the profile is bound to raCertAuth, so only the IPA framework (which'
          ' validates SANs against the principal) can enrol. Direct agent use bypasses that check.',
          'Keep agent certificates (ra-agent / admin cert) tightly protected; prefer server-generated SANs.',
          'profile'),
    # ── httpd ───────────────────────────────────────────────────
    _rule('OIPA-110', 'httpd', 'high', 'IPA web server allows SSLv3 / TLS 1.0 / TLS 1.1', 'CWE-327', 'T1557',
          'SSLProtocol / NSSProtocol enables legacy protocols on the IPA UI/API and CA proxy virtual host.',
          'SSLProtocol -all +TLSv1.2 +TLSv1.3 (or rely on `update-crypto-policies --set DEFAULT`).'),
    _rule('OIPA-111', 'httpd', 'high', 'Weak cipher suites on the IPA web server', 'CWE-327', 'T1557',
          'SSLCipherSuite / NSSCipherSuite enables RC4, DES/3DES, NULL, EXPORT, aNULL or MD5 suites.',
          'Use SSLCipherSuite PROFILE=SYSTEM (system crypto policy) and remove NSSCipherSuite overrides.'),
    _rule('OIPA-112', 'httpd', 'medium', 'TLS compression enabled', 'CWE-200', 'T1557',
          'SSLCompression on enables CRIME-style recovery of session cookies (ipa_session).',
          'SSLCompression off.'),
    _rule('OIPA-113', 'httpd', 'medium', 'Insecure TLS renegotiation on mod_nss', 'CWE-310', 'T1557',
          'NSSRenegotiation on without NSSRequireSafeNegotiation on.',
          'NSSRenegotiation off (or migrate to mod_ssl, IdM ≥ 4.7).'),
    _rule('OIPA-114', 'httpd', 'low', 'Legacy mod_nss still active', 'CWE-1104', '',
          'nss.conf has NSSEngine on. IdM moved to mod_ssl in 4.7; mod_nss is unmaintained and its NSS DB'
          ' (/etc/httpd/alias) holds another copy of the server key.',
          'Complete the mod_ssl migration and remove mod_nss.'),
    _rule('OIPA-116', 'httpd', 'medium', 'IPA UI/API reachable over plain HTTP', 'CWE-319', 'T1040',
          'No RewriteRule forces /ipa/* to https:// — credentials and session cookies may be sent in clear.',
          'Restore /etc/httpd/conf.d/ipa-rewrite.conf (RewriteRule ^/ipa/(.*) https://…).'),
    _rule('OIPA-117', 'httpd', 'high', 'CA agent interface without client-certificate check', 'CWE-306', 'T1649',
          'ipa-pki-proxy.conf sets SSLVerifyClient/NSSVerifyClient none on /ca/agent, /kra/agent or /ca/admin;'
          ' agent authentication then depends on headers forwarded by the proxy.',
          'Use SSLVerifyClient optional / require on agent and admin locations (IdM default).'),
    # ── sessions / IPA API ──────────────────────────────────────
    _rule('OIPA-120', 'session', 'medium', 'Web UI session timeout too long', 'CWE-613', 'T1550.004',
          'session_auth_duration (default.conf) or SessionMaxAge (ipa.conf) exceeds the baseline; a stolen'
          ' ipa_session cookie stays usable for hours.',
          'session_auth_duration = 20 minutes in /etc/ipa/default.conf, then `systemctl restart httpd`.',
          'default_conf'),
    _rule('OIPA-122', 'session', 'medium', 'ipa_session cookie without Secure / HttpOnly', 'CWE-614', 'T1539',
          'SessionCookieName in ipa.conf lacks the secure and/or httponly attribute.',
          'SessionCookieName ipa_session path=/ipa;httponly;secure;', 'httpd'),
    _rule('OIPA-125', 'session', 'high', 'IPA API endpoint configured over HTTP', 'CWE-319', 'T1040',
          'xmlrpc_uri / jsonrpc_uri in default.conf uses http:// — ipa CLI sessions and Kerberos-negotiated cookies'
          ' cross the network unencrypted.',
          'xmlrpc_uri = https://FQDN/ipa/xml', 'default_conf'),
    _rule('OIPA-126', 'session', 'medium', 'IPA framework uses remote cleartext LDAP', 'CWE-319', 'T1040',
          'ldap_uri uses ldap:// to a remote host instead of ldapi:// (local socket) or ldaps://.',
          'ldap_uri = ldapi://%2fvar%2frun%2fslapd-REALM.socket', 'default_conf'),
    _rule('OIPA-127', 'session', 'medium', 'IPA framework debug enabled', 'CWE-489', 'T1005',
          'debug = True logs full API requests (including some parameters) in httpd error_log.',
          'Remove debug = True from /etc/ipa/server.conf / default.conf.', 'default_conf'),
    _rule('OIPA-128', 'session', 'high', 'IPA running in developer mode', 'CWE-489', 'T1190',
          'mode = developer enables developer-only behaviour (relaxed checks, extra introspection).',
          'mode = production', 'default_conf'),
    # ── DNS ─────────────────────────────────────────────────────
    _rule('OIPA-130', 'dns', 'info', 'DNS dynamic updates allowed beyond krb5-self', 'CWE-284', 'T1557',
          'Dynamic update is TRUE and the BIND update policy grants more than self-updates (wildcard, any,'
          ' subdomain/zonesub or no policy). Any principal in scope can re-point other names.',
          'Keep the IdM default policy: grant REALM krb5-self * A; … AAAA; … SSHFP;', 'dnszone'),
    _rule('OIPA-131', 'dns', 'low', 'Zone transfer allowed to any', 'CWE-200', 'T1590.002',
          'idnsAllowTransfer is any — the full zone (hosts, SRV records of the realm) can be pulled.',
          '`ipa dnszone-mod ZONE --allow-transfer="none;"` or list secondaries.', 'dnszone'),
    # ── permissions ─────────────────────────────────────────────
    _rule('OIPA-140', 'perms', 'critical', 'CA private key material readable by others', 'CWE-732', 'T1552.004',
          'A CA key container (cacert.p12, pki-tomcat NSS key DB) is world-readable — the CA signing key lets an'
          ' attacker issue certificates for any user or host (PKINIT, smart-card logon, TLS).',
          'chmod 0600 (owner root or pkiuser); rotate the CA if exposure cannot be ruled out.'),
    _rule('OIPA-141', 'perms', 'high', 'IPA RA agent key exposed', 'CWE-732', 'T1552.004',
          '/var/lib/ipa/ra-agent.key (IPA RA, a Dogtag agent) is readable beyond root/ipaapi.',
          'chmod 0440 root:ipaapi /var/lib/ipa/ra-agent.key'),
    _rule('OIPA-142', 'perms', 'high', 'NSS DB PIN / password file readable', 'CWE-732', 'T1552.001',
          'pin.txt / pwdfile.txt / password.conf contain the NSS database PIN (and for Dogtag the internaldb'
          ' password).',
          'chmod 0600 (dirsrv / pkiuser / root).'),
    _rule('OIPA-143', 'perms', 'high', 'Server NSS key database world-readable', 'CWE-732', 'T1552.004',
          'key4.db / key3.db of 389-DS or httpd is world-readable.',
          'chmod 0600 key4.db (owner dirsrv / root).'),
    _rule('OIPA-144', 'perms', 'medium', 'IPA configuration file writable by others', 'CWE-732', 'T1574',
          '/etc/ipa/default.conf (or another IPA config) is group/world-writable; an attacker can point the'
          ' framework at their own LDAP/XML-RPC endpoint.',
          'chmod 0644 root:root /etc/ipa/default.conf'),
    _rule('OIPA-145', 'perms', 'high', 'httpd TLS private key readable', 'CWE-732', 'T1552.004',
          '/var/lib/ipa/private/httpd.key (IPA web server key) is group- or world-readable.',
          'chmod 0600 root:root /var/lib/ipa/private/httpd.key'),
    _rule('OIPA-146', 'perms', 'high', 'Service keytab readable by others', 'CWE-732', 'T1558',
          'A keytab (HTTP, ldap, host) is readable beyond its service account — the keys allow impersonating the'
          ' service and forging service tickets (silver tickets).',
          'chmod 0600 (owner apache / dirsrv / root).'),
    _rule('OIPA-147', 'perms', 'high', 'IPA secret store readable', 'CWE-732', 'T1552.001',
          'Files under /var/lib/ipa/passwds or unencrypted backups are readable by others.',
          'chmod 0600/0700 root; encrypt backups (ipa-backup --gpg).'),
    _rule('OIPA-148', 'perms', 'critical', 'KDC master key stash readable', 'CWE-732', 'T1558.001',
          'The krb5kdc stash file (.k5.REALM) decrypts every Kerberos key in LDAP including krbtgt — golden tickets'
          ' for the whole realm.',
          'chmod 0600 root:root /var/kerberos/krb5kdc/.k5.REALM'),
    _rule('OIPA-149', 'perms', 'high', 'Dogtag CS.cfg world-readable', 'CWE-732', 'T1552.001',
          'CS.cfg contains internal database credentials and subsystem configuration.',
          'chmod 0660 pkiuser:pkiuser CS.cfg'),
    # ── inputs / coverage ───────────────────────────────────────
    _rule('OIPA-190', 'parser', 'info', 'Audit inputs', '', '',
          'Summary of parsed inputs.',
          '—'),
    _rule('OIPA-191', 'parser', 'info', 'Input not recognised / unparsable', '', '',
          'A file could not be classified or parsed; its checks were skipped.',
          'Provide plain `ipa … --all` text exports or the original configuration file, or force a type with --as'
          ' KIND:FILE.'),
    _rule('OIPA-192', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading an input.',
          'Check path and permissions.'),
    _rule('OIPA-193', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an exception; other checks continued.',
          'Report the input format to the author.'),
    _rule('OIPA-194', 'parser', 'info', 'Input not provided — checks skipped', '', '',
          'Coverage gap: one of the supported inputs was not supplied, so its rules could not be evaluated.',
          'Supply the missing export (see --help for the expected commands).'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": scrub(evidence), "file": file, "line": int(line or 0),
    }
