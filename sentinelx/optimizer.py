"""
Control optimizer — weighted greedy Set Cover.

Universe  : current attack paths to crown jewels (weighted by risk)
Sets      : each candidate control 'covers' the paths it breaks
Objective : break all paths with minimum effort.
Greedy rule picks max (uncovered risk broken / effort) each round —
the classic H(n) ≈ ln(n) approximation for weighted set cover.

Baseline  : traditional 'patch the highest CVSS first' strategy.
"""
from __future__ import annotations


def coverage(lab, paths):
    cov = {}
    for cid in lab.controls:
        if cid in lab.applied:
            continue
        cov[cid] = {p["id"] for p in paths if lab.control_breaks_path(cid, p["nodes"])}
    return cov


def greedy_plan(lab, paths):
    risk = {p["id"]: p["risk"] for p in paths}
    cov = coverage(lab, paths)
    uncovered = set(risk)
    chosen, curve = [], [(0, 0, sum(risk.values()))]
    effort = 0
    while uncovered:
        best, best_val = None, 0
        for cid, s in cov.items():
            gain = sum(risk[x] for x in s & uncovered)
            val = gain / lab.controls[cid]["effort"]
            if val > best_val:
                best, best_val = cid, val
        if best is None:
            break
        broken = cov[best] & uncovered
        uncovered -= broken
        effort += lab.controls[best]["effort"]
        chosen.append(dict(control=best, name=lab.controls[best]["name"], type=lab.controls[best]["type"],
                           effort=lab.controls[best]["effort"], paths_broken=len(broken),
                           risk_removed=round(sum(risk[x] for x in broken), 1)))
        curve.append((len(chosen), effort, sum(risk[x] for x in uncovered)))
    return chosen, curve


def cvss_first_plan(lab, paths):
    """Baseline: fix findings in descending CVSS order (non-CVE controls last)."""
    risk = {p["id"]: p["risk"] for p in paths}
    cov = coverage(lab, paths)

    def ctrl_cvss(cid):
        best = 0
        for u, v in lab.controls[cid]["breaks"]:
            via = lab.edges.get((u, v), {}).get("via")
            if via in lab.vulns:
                best = max(best, lab.vulns[via]["cvss"])
        return best

    order = sorted(cov, key=lambda c: (-ctrl_cvss(c), c))
    uncovered = set(risk)
    chosen, curve, effort = [], [(0, 0, sum(risk.values()))], 0
    for cid in order:
        if not uncovered:
            break
        broken = cov[cid] & uncovered
        uncovered -= broken
        effort += lab.controls[cid]["effort"]
        chosen.append(dict(control=cid, name=lab.controls[cid]["name"], cvss=ctrl_cvss(cid),
                           effort=lab.controls[cid]["effort"], paths_broken=len(broken)))
        curve.append((len(chosen), effort, sum(risk[x] for x in uncovered)))
    return chosen, curve


def leverage_table(lab, paths):
    cov = coverage(lab, paths)
    rows = []
    for cid, s in cov.items():
        rows.append(dict(Control=cid, Name=lab.controls[cid]["name"], Type=lab.controls[cid]["type"],
                         Effort=lab.controls[cid]["effort"], **{"Paths broken": len(s)},
                         **{"Risk removed": round(sum(p["risk"] for p in paths if p["id"] in s), 1)}))
    rows.sort(key=lambda r: (-r["Paths broken"], -r["Risk removed"]))
    return rows
