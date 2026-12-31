from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_audit_exports, module_audit_root, module_category_view, module_collect_guide, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Offline Root",   "server tree / image (+ exports)"),
    ("2",  C.GREEN,   "Audit ipa Exports",    "config / pwpolicy / hbac / sudo / users …"),
    ("3",  C.GREEN,   "Scan This Server",     "standard paths, read-only"),
    ("4",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("5",  C.MAGENTA, "Hardened Templates",   "default.conf / dse / CS.cfg / profile / httpd"),
    ("6",  C.CYAN,    "Collection Guide",     "read-only commands that produce the exports"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened IdM server"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_audit_root,
    "2": module_audit_exports,
    "3": module_scan_local,
    "4": module_category_view,
    "5": module_hardening_template,
    "6": module_collect_guide,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "C": module_compare, "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
