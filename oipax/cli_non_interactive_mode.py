from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from .identity_constants import __edition__, __website__
from .audit_scoring import audit_bundles, filter_min, worst_severity
from .bundle import Bundle, load_root
from .collection_guide import COLLECT_GUIDE
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .exports import EXPORTERS, _md_esc
from .finding_model import KINDS, SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """inputs (all optional, combine freely — one IdM server per run):
  -r/--root DIR      server filesystem or offline image: default.conf, dse.ldif, CS.cfg, profiles,
                     httpd conf.d and key / PIN / keytab permissions are discovered automatically
  -e/--exports DIR   text exports of `ipa config-show/pwpolicy-find/hbacrule-find/sudorule-find/
                     user-find/service-find/dnszone-find --all` (type detected from content)
  -i/--input FILE    any single supported file (repeatable); --as KIND:FILE forces the type

examples:
  sudo OIpaX --scan --exports ~/oipax-exports           audit this IdM server + exports
  OIpaX --root /mnt/ipa1 -e ./exports --sarif -o oipax.sarif --fail-on high
  OIpaX -i dse.ldif -i CS.cfg --min-severity high        quick look at two files
  OIpaX --collect-guide | --list-rules --format md | --explain OIPA-001 | --template dse
  OIpaX --demo                                           self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "input", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["source"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(10) + r["severity"].upper().ljust(10) + r["category"].ljust(13) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OIpaX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OIpaX — offline, read-only FreeIPA / Red Hat IdM server configuration auditor")
    parser.add_argument("-r", "--root", metavar="DIR", help="IdM server filesystem root / offline image")
    parser.add_argument("--scan", action="store_true", help="audit this host's standard IdM paths (read-only)")
    parser.add_argument("-e", "--exports", metavar="DIR", action="append", help="directory of `ipa … --all` exports")
    parser.add_argument("-i", "--input", metavar="FILE", action="append", help="single input file (repeatable)")
    parser.add_argument("--as", dest="forced", metavar="KIND:FILE", action="append",
                        help="force an input type, KIND one of: " + ", ".join(KINDS))
    parser.add_argument("--label", help="report label (default: root / host)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip key / secret file permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OIPA-001)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--collect-guide", action="store_true", help="print the read-only export commands")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OIpaX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.collect_guide:
        return _emit(COLLECT_GUIDE, args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    label = args.label or (str(ctx.root) if ctx.root else ("localhost" if args.scan else "inputs"))
    b = Bundle(ctx, label)
    if args.root or args.scan:
        load_root(b, ctx.root if ctx.root else Path("/"))
    for d in args.exports or []:
        p = Path(d).expanduser()
        if not p.is_dir():
            print(f"[ERROR] exports directory not found: {d}", file=sys.stderr)
            return 1
        b.add_dir(p)
    for f in args.input or []:
        p = Path(f).expanduser()
        if p.is_dir():
            b.add_dir(p)
        elif p.is_file():
            b.add(p)
        else:
            print(f"[ERROR] not found: {f}", file=sys.stderr)
            return 1
    for spec in args.forced or []:
        kind, _, f = spec.partition(":")
        if kind not in KINDS or not Path(f).expanduser().is_file():
            print(f"[ERROR] bad --as value (KIND:FILE): {spec}", file=sys.stderr)
            return 1
        b.add(Path(f).expanduser(), kind)
    if not any(b.inputs.values()) and not b.perm_targets:
        if args.root or args.scan or args.exports or args.input or args.forced:
            print("[!] no FreeIPA / IdM inputs recognised", file=sys.stderr)
            return 1
        parser.print_help()
        return 0

    result = audit_bundles([b])
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
