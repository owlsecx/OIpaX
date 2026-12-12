# OIpaX — Offline FreeIPA / IdM Configuration Auditor
# Audits a FreeIPA / Identity-Management deployment off disk — the IPA
# config, users and services, HBAC / sudo rules and password policy,
# the backing 389 Directory Server (dse.ldif) and replication, the
# Dogtag CA (CS.cfg) and certificate profiles, httpd / session config
# and key/secret file permissions — following --root for extracted
# trees. Maps each finding to CWE and MITRE ATT&CK, scores an A–F
# grade, ships hardened templates and a read-only collection guide,
# and exports TXT / MD / JSON / CSV / SARIF. Standard library only.

__version__ = "1.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
