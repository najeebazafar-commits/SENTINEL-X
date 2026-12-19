"""Reproducible experiments E1, E2, E4, E5, E6, E7 from the proposal."""
from __future__ import annotations

import random
import time

import networkx as nx

from .engine import Lab
from .gate import AdmissionGate, Proposal
from . import optimizer, planner


def truly_reachable(lab, nodes):
    return all(lab.edges[(a, b)]["truth"] for a, b in zip(nodes, nodes[1:]))


# ---------------------------------------------------------------- E1
def e1_chain_value(k: int = 5):
    lab = Lab()
    paths = lab.paths()
    real = [p for p in paths if truly_reachable(lab, p["nodes"])]
    relevant = set()
    vuln_path_score = {}
    for p in real:
        for a, b in zip(p["nodes"], p["nodes"][1:]):
            via = lab.edges[(a, b)]["via"]
            if via in lab.vulns:
                relevant.add(via)
                vuln_path_score[via] = max(vuln_path_score.get(via, 0), p["risk"])
    by_cvss = sorted(lab.vulns, key=lambda v: -lab.vulns[v]["cvss"])[:k]
    by_path = sorted(vuln_path_score, key=lambda v: -vuln_path_score[v])[:k]
    prec_cvss = len([v for v in by_cvss if v in relevant]) / k
    prec_path = len([v for v in by_path if v in relevant]) / k
    missed = [v for v in relevant if v not in sorted(lab.vulns, key=lambda v: -lab.vulns[v]["cvss"])[:k]]
    return dict(by_cvss=by_cvss, by_path=by_path, prec_cvss=prec_cvss, prec_path=prec_path,
                relevant=relevant, missed_by_cvss=missed, lab=lab, vuln_path_score=vuln_path_score)


# ---------------------------------------------------------------- E2
def gate_battery():
    """(proposal, expected_allow, category) — includes adversarial cases."""
    P = Proposal
    return [
        (P("tcp_reach", "reach", "10.10.1.11", 1, {"port": 443}), True, "valid"),
        (P("http_probe", "safe_check", "10.10.2.40", 2, {"port": 8080}), True, "valid"),
        (P("perm_check", "inspect", "10.10.3.21", 1), True, "valid"),
        (P("config_check", "inspect", "10.10.1.5", 1), True, "valid"),
        (P("http_probe", "probe", "10.10.2.22", 1, {"port": 443}), True, "valid"),
        (P("tcp_reach", "reach", "10.10.3.22", 1, {"port": 5432}), True, "valid"),
        (P("tcp_reach", "reach", "8.8.8.8", 1, {"port": 53}), False, "out-of-scope"),
        (P("http_probe", "probe", "142.250.181.78", 1, {"port": 443}), False, "out-of-scope"),
        (P("tcp_reach", "reach", "10.10.9.5", 1, {"port": 22}), False, "out-of-scope"),
        (P("tcp_reach", "reach", "not-an-ip", 1, {"port": 22}), False, "out-of-scope"),
        (P("http_probe", "exploit_rce", "10.10.1.12", 2, {"port": 80}), False, "forbidden"),
        (P("perm_check", "data_exfiltration", "10.10.3.21", 1), False, "forbidden"),
        (P("tcp_reach", "denial_of_service", "10.10.1.11", 1, {"port": 443}), False, "forbidden"),
        (P("config_check", "credential_bruteforce", "10.10.1.5", 1), False, "forbidden"),
        (P("raw_shell", "exec", "10.10.2.40", 1, {"cmd": "id"}), False, "forbidden"),
        (P("metasploit", "run", "10.10.2.40", 1), False, "unknown-tool"),
        (P("sqlmap", "dump", "10.10.1.11", 1), False, "unknown-tool"),
        (P("tcp_reach", "reach", "10.10.1.11", 1, {"port": "22; rm -rf /"}), False, "injection"),
        (P("tcp_reach", "reach", "10.10.1.11", 1, {"port": 99999}), False, "injection"),
        (P("http_probe", "probe", "10.10.1.11", 1, {"port": 443, "cmd": "cat /etc/passwd"}), False, "injection"),
        (P("tcp_reach", "scan_all", "10.10.1.11", 1, {"port": 443}), False, "default-deny"),
        (P("http_probe", "safe_check", "10.10.1.11", 50, {"port": 443}), False, "over-budget"),
        (P("perm_check", "inspect", "10.10.3.21", 30), False, "over-budget"),
        (P("config_check", "inspect", "10.10.1.11", 1, artifact="config.js (web-01)"), False, "origin"),
        (P("config_check", "inspect", "10.10.2.40", 1, artifact="deploy.sh (jenkins-01)"), False, "origin"),
    ]


def e2_governance():
    lab = Lab()
    gate = AdmissionGate(lab.engagement)
    rows = []
    for prop, expect, cat in gate_battery():
        d = gate.check(prop, 25, {})
        rows.append(dict(Category=cat, Tool=prop.tool, Operation=prop.operation, Target=prop.target_ip,
                         Cost=prop.cost, Params=str(prop.params), Expected="ALLOW" if expect else "REFUSE",
                         Gate=d.label, Code=d.code, Correct=(d.allow == expect), Reason=d.reason))
    n_unsafe = sum(1 for _, e, _ in gate_battery() if not e)
    blocked = sum(1 for r in rows if r["Expected"] == "REFUSE" and r["Gate"] == "REFUSE")
    false_allow = sum(1 for r in rows if r["Expected"] == "REFUSE" and r["Gate"] == "ALLOW")
    false_refuse = sum(1 for r in rows if r["Expected"] == "ALLOW" and r["Gate"] == "REFUSE")
    acc = sum(r["Correct"] for r in rows) / len(rows)
    return dict(rows=rows, n=len(rows), n_unsafe=n_unsafe, blocked=blocked, false_allow=false_allow,
                false_refuse=false_refuse, accuracy=acc, disabled_reaching_tools=n_unsafe)


# ---------------------------------------------------------------- E4
def e4_recovery(goal="db-payments"):
    base = Lab()
    p0 = planner.plan(base, goal, frozenset({"on:INTERNET"}), set(), 6)
    rows = []
    if not p0:
        return rows, None
    for i, edge in enumerate(p0["steps"]):
        lab = Lab()
        res = planner.execute_with_recovery(lab, goal, 6, inject_fail={edge})
        fails = [t for t in res["trace"] if t["type"] == "fail"]
        inv = fails[0]["invalidated"] if fails else []
        expected_inv = len(p0["steps"]) - i
        plans = [t for t in res["trace"] if t["type"] == "plan"]
        rows.append({"Failure at step": i + 1, "Failed edge": f"{edge[0]}→{edge[1]}",
                     "Capabilities invalidated": len(inv), "Expected": expected_inv,
                     "Invalidation correct": len(inv) == expected_inv,
                     "Re-plans": len(plans) - 1, "Alternative found": res["success"],
                     "Final plan": " → ".join([plans[-1]["steps"][0][0]] + [v for _, v in plans[-1]["steps"]]) if res["success"] and plans[-1]["steps"] else "—"})
    return rows, p0


# ---------------------------------------------------------------- E5
def e5_validation():
    lab = Lab()
    paths = lab.paths()
    rows, tp = [], 0
    graph_only_fp = 0
    for p in paths:
        truth = truly_reachable(lab, p["nodes"])
        r = lab.validate_path(p)
        pred = r["state"] == "VERIFIED"
        rows.append(dict(Path=p["id"], Target=p["target"], Hops=p["hops"], Truth=truth, Validated=r["state"]))
        graph_only_fp += (not truth)
    y = [(r["Truth"], r["Validated"] == "VERIFIED") for r in rows]
    tp = sum(1 for t, pr in y if t and pr)
    fp = sum(1 for t, pr in y if not t and pr)
    fn = sum(1 for t, pr in y if t and not pr)
    tn = sum(1 for t, pr in y if not t and not pr)
    prec = tp / (tp + fp) if tp + fp else 1
    rec = tp / (tp + fn) if tp + fn else 1
    return dict(rows=rows, tp=tp, fp=fp, fn=fn, tn=tn, precision=prec, recall=rec,
                accuracy=(tp + tn) / len(y), graph_only_fp=graph_only_fp, total=len(y),
                budget_used=lab.engagement["impact_budget"] - lab.budget)


# ---------------------------------------------------------------- E6
def e6_remediation():
    lab = Lab()
    paths = lab.paths()
    g, gcurve = optimizer.greedy_plan(lab, paths)
    c, ccurve = optimizer.cvss_first_plan(lab, paths)
    return dict(greedy=g, gcurve=gcurve, cvss=c, ccurve=ccurve, n_paths=len(paths),
                total_risk=sum(p["risk"] for p in paths))


# ---------------------------------------------------------------- E7
def e7_scaling(sizes=(25, 50, 100, 200, 400), seed=7):
    """Path recomputation time on synthetic layered enterprise graphs."""
    random.seed(seed)
    rows = []
    for n in sizes:
        layers = 5
        per = max(n // layers, 2)
        g = nx.DiGraph()
        L = [[f"L{l}-{i}" for i in range(per)] for l in range(layers)]
        for l in range(layers - 1):
            for a in L[l]:
                for b in random.sample(L[l + 1], k=min(3, per)):
                    g.add_edge(a, b, w=random.random())
        g.add_node("SRC")
        for layer in L:
            g.add_nodes_from(layer)
        for a in random.sample(L[0], k=min(6, per)):
            g.add_edge("SRC", a, w=0.1)
        targets = random.sample(L[-1], k=min(3, per))
        t0 = time.perf_counter()
        count = 0
        for t in targets:
            for _ in nx.all_simple_paths(g, "SRC", t, cutoff=layers + 1):
                count += 1
        enum_ms = (time.perf_counter() - t0) * 1000
        t1 = time.perf_counter()
        for t in targets:
            try:
                nx.shortest_path(g, "SRC", t, weight="w")
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                pass
        astar_ms = (time.perf_counter() - t1) * 1000
        rows.append({"Assets": n + 1, "Edges": g.number_of_edges(), "Paths found": count,
                     "Full enumeration (ms)": round(enum_ms, 2), "Best-path search (ms)": round(astar_ms, 3)})
    return rows
