from __future__ import annotations

from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, Optional

from .identity_constants import __author__, __edition__, __license__, __website__
from .audit_scoring import audit_bundles, filter_min
from .bundle import Bundle, load_root
from .collection_guide import COLLECT_GUIDE
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .path_helpers import Ctx
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (path_is_file(p) or (allow_dir and path_is_dir(p))):
        err("Not found: " + str(p))
        return None
    return p

def _show_inputs(b: Bundle) -> None:
    section("Inputs")
    for k, v in b.inputs.items():
        for disp, _t in v:
            print("  │ " + color(k.ljust(13), C.CYAN) + color(disp, C.WHITE))

def _run_bundle(b: Bundle, label: str) -> None:
    if not any(b.inputs.values()) and not b.perm_targets:
        warn("Nothing to audit — no recognised inputs.")
        return
    _show_inputs(b)
    total = sum(len(v) for v in b.inputs.values()) or 1
    print(progress_bar(total, total, label="inputs loaded"))
    res = spinner_run(lambda: audit_bundles([b]), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _maybe_exports(b: Bundle) -> None:
    if confirm("Add a directory of `ipa … --all` exports?", True):
        d = _ask_path("Exports directory", must_dir=True)
        if d:
            n = b.add_dir(d)
            ok(str(n) + " export file(s) recognised")

def module_audit_root() -> None:
    print_header("Audit an offline IdM server tree (--root)")
    hint("A mounted image, backup or copy of / — /etc/ipa, /etc/dirsrv, /var/lib/pki, /etc/httpd are read.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    b = Bundle(Ctx(str(p)), _safe_name(str(p)))
    n = spinner_run(lambda: load_root(b, b.ctx.root or p), "discovering")
    ok(str(n) + " configuration file(s) found, " + str(len(b.perm_targets)) + " sensitive file(s) to stat")
    _maybe_exports(b)
    _run_bundle(b, _safe_name(str(p)))

def module_audit_exports() -> None:
    print_header("Audit `ipa` command exports")
    hint("Directory with config.txt, pwpolicy.txt, hbac.txt, sudo.txt, users.txt, services.txt … (any names —"
         " the type is detected from the content). Option [6] prints the collection commands.")
    d = _ask_path("Exports directory", must_dir=True)
    if not d:
        return
    b = Bundle(Ctx(None), _safe_name(str(d)))
    b.add_dir(d)
    _run_bundle(b, _safe_name(str(d)))

def module_scan_local() -> None:
    print_header("Scan this IdM server (read-only)")
    hint("Reads the standard paths under / and stats key files. Run as root for complete results. No network.")
    b = Bundle(Ctx(None), "localhost")
    n = spinner_run(lambda: load_root(b, Path("/")), "discovering")
    if not n and not b.perm_targets:
        warn("No IdM server configuration found on this host.")
        return
    _maybe_exports(b)
    _run_bundle(b, "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_collect_guide() -> None:
    print_header("Input collection guide")
    hint("Read-only commands to run on the IdM server; OIpaX itself never contacts the server.")
    print(color(COLLECT_GUIDE, C.GREEN))
    offer_save(COLLECT_GUIDE, "oipax-collect.sh")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OIPA-001 or 1)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(HARDENED_TEMPLATES)
    opts = {str(i): k + "  (" + HARDENED_TEMPLATES[k][0] + ")" for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    fname, text = HARDENED_TEMPLATES[keys[int(ch) - 1]]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OIpaX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "oipax-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 0 <= nv <= 100000:
                        raise ValueError("value must be 0–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OIpaX")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline and read-only: files are only read — never modified; no LDAP, Kerberos or HTTP connections.")
    hint("Scope: the FreeIPA / IdM *server* (policy, 389-DS, Dogtag, httpd, keys). SSSD clients, generic LDAP")
    hint("servers and Active Directory are covered by OSssdX, OLdapX and OAD respectively.")
    hint("Secrets (DM password, replica credentials, CS.cfg passwords) are always masked unless show_secrets.")
    hint("Audit only systems you own or are authorised to assess.")
