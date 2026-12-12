from __future__ import annotations

import time
from typing import Any, Dict, List, Set, Tuple

from .identity_constants import __version__
from .bundle import Bundle
from .checks_389ds import check_dse
from .checks_dogtag import check_cscfg, check_profiles
from .checks_hbac_sudo import check_dns, check_hbac, check_pwpolicy, check_sudo
from .checks_httpd import check_default_conf, check_httpd
from .checks_ipa import Facts, check_ipa_config, check_services, check_users
from .checks_secrets import check_perms
from .colour_design_system import C
from .finding_model import KINDS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OIPA-193", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

_CHECKS: List[Tuple[str, Any, Tuple[str, ...]]] = [
    # (name, function, input kinds it needs)
    ("default.conf",    check_default_conf, ("default_conf",)),
    ("ipa config",      check_ipa_config,   ("config",)),
    ("password policy", check_pwpolicy,     ("pwpolicy",)),
    ("HBAC",            check_hbac,         ("hbac",)),
    ("sudo",            check_sudo,         ("sudo",)),
    ("users",           check_users,        ("users",)),
    ("services",        check_services,     ("services",)),
    ("DNS zones",       check_dns,          ("dnszone",)),
    ("389-DS",          check_dse,          ("dse",)),
    ("Dogtag CS.cfg",   check_cscfg,        ("cscfg",)),
    ("profiles",        check_profiles,     ("profile",)),
    ("httpd",           check_httpd,        ("httpd",)),
    ("permissions",     check_perms,        ()),
]

# Inputs whose absence is reported as a coverage gap (DNS / profiles are optional).
_CORE_KINDS: Tuple[str, ...] = ("default_conf", "dse", "config", "pwpolicy", "hbac", "sudo", "users", "services",
                                "cscfg", "httpd")

def audit_bundle(b: Bundle) -> Dict[str, Any]:
    t0 = time.time()
    fx = Facts()
    ff: List[Dict[str, Any]] = list(b.notes)
    for name, fn, _kinds in _CHECKS:
        _safe_run(ff, lambda fn=fn: fn(b, fx), name)
    present = [k for k in KINDS if b.has(k)]
    missing = [k for k in _CORE_KINDS if not b.has(k)]
    if missing:
        ff.append(finding("OIPA-194", evidence="missing: " + ", ".join(KINDS[k] for k in missing)))
    ff.append(finding("OIPA-190", evidence=str(sum(len(v) for v in b.inputs.values())) + " input(s): " +
                      ", ".join(k + "×" + str(len(b.inputs[k])) for k in present) +
                      ("; " + str(len(b.perm_targets)) + " sensitive file(s) stat'ed" if b.perm_targets else "")))
    ff = sort_findings(dedupe(ff))
    summary: Dict[str, Any] = {"role": "FreeIPA / IdM server"}
    summary.update(fx.summary)
    return {
        "target": b.label, "path": str(b.ctx.root) if b.ctx.root else b.label,
        "kind": "ipa", "role": summary["role"], "summary": summary, "findings": ff,
        "inputs": {k: [d for d, _t in v] for k, v in b.inputs.items() if v},
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_bundles(bundles: List[Bundle]) -> Dict[str, Any]:
    reports = [audit_bundle(b) for b in bundles]
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OIpaX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(bundles[0].ctx.root) if bundles and bundles[0].ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
