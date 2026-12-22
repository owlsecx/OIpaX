<h1 align="center">🦉 OIpaX</h1>

<p align="center"><b>Offline FreeIPA / IdM Configuration Auditor</b><br/>
IPA config · HBAC / sudo · 389-ds & replication · Dogtag CA · httpd / sessions · secret perms</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OIpaX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only identity infrastructure you own or are explicitly permitted to assess. OIpaX is offline and read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OIpaX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OIpaX audits a FreeIPA / Identity-Management deployment from its configuration on
disk. It reads the IPA config, users and services, HBAC / sudo rules and
password policy, the backing 389 Directory Server (`dse.ldif`) and replication
agreements, the Dogtag CA (`CS.cfg`) and certificate profiles, the httpd and
session configuration and key/secret file permissions — following `--root` for
an extracted filesystem. Each finding maps to a CWE and a MITRE ATT&CK
technique, is scored into an A–F grade, and can be exported as TXT / Markdown /
JSON / CSV / SARIF. It ships hardened templates and a read-only collection guide
(the exact commands that produce its inputs). Strictly offline and read-only.

---

## 💭 Why I built this

FreeIPA is a stack — IPA, 389-ds, Dogtag, Kerberos, httpd — and a weakness in any
layer undermines the whole identity domain: an `allow_all` HBAC rule, a 389-ds
replica binding in cleartext, a Dogtag profile that over-issues, a world-readable
keytab. I wanted one offline pass that understands all the layers together, maps
each issue to a framework, and produces a gradeable report plus the exact
read-only commands to collect the evidence — without logging into the IdM.

---

## ✨ Features

- **IPA** — config, users, services
- **HBAC / sudo** rules and **password policy**
- **389 Directory Server** — `dse.ldif` security and **replication** agreements
- **Dogtag CA** — `CS.cfg` and certificate profiles
- **httpd** — `default.conf`, session configuration
- **Secrets** — key / secret file permissions
- **Framework mapping** — CWE + MITRE ATT&CK, severity, A–F grade
- `--root`-aware discovery for extracted filesystem trees
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened templates** and a read-only **collection guide**
- **Self-test** (`--demo`) with a generated insecure deployment
- Interactive menu-driven TUI and a full non-interactive CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OIpaX` from the
[v1.0 release](https://github.com/owlsecx/OIpaX/releases/tag/v1.0):

```bash
chmod +x OIpaX
./OIpaX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OIpaX.git
cd OIpaX
python3 -m oipax --help        # run in place
pip install .                  # or install the `OIpaX` command
```

---

## 🚀 Usage

```bash
OIpaX                                            # interactive menu
OIpaX --demo                                     # generated insecure deployment
OIpaX --root ./rootfs --scan                     # audit an extracted tree
OIpaX --as ipa:/etc/ipa/default.conf --label prod
OIpaX --scan -f sarif -o out.sarif --fail-on high  # CI gate
OIpaX --template | --collect-guide               # hardening & evidence commands
OIpaX --explain IPA-001 | --list-rules | --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`oipax/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OIpaX.desktop
oipax/
oipax/__init__.py
oipax/__main__.py
oipax/audit_scoring.py
oipax/banner.py
oipax/bundle.py
oipax/checks_389ds.py
oipax/checks_dogtag.py
oipax/checks_hbac_sudo.py
oipax/checks_httpd.py
oipax/checks_ipa.py
oipax/checks_secrets.py
oipax/cli_non_interactive_mode.py
oipax/collection_guide.py
oipax/colour_design_system.py
oipax/config.py
oipax/demo_selftest.py
oipax/entry_point.py
oipax/exports.py
oipax/finding_model.py
oipax/hardened_templates.py
oipax/identity_constants.py
oipax/input_classification.py
oipax/interactive_modules.py
oipax/knowledge_base.py
oipax/main_menu.py
oipax/parsers.py
oipax/path_helpers.py
oipax/rendering.py
oipax/rule_catalogue.py
oipax/save_clipboard.py
oipax/ui_primitives.py
```

---

## 🔍 Transparency

OIpaX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OIpaX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
