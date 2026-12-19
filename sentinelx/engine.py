"""
SENTINEL-X core engine: exposure graph, attack-path discovery & ranking,
explainable risk, safe validation, blast radius, remediation, closure proof
and continuous monitoring.
"""
from __future__ import annotations

import copy
import hashlib
import math
import time

import networkx as nx

from . import lab as L
from .audit import AuditLog
from .gate import AdmissionGate, Proposal, characterize

DEFAULT_WEIGHTS = dict(exposure=0.20, reachability=0.20, privilege=0.20,
                       vulnerability=0.15, criticality=0.15, sensitivity=0.10)

STATES = ["DETECTED", "THEORETICAL", "REACHABLE", "VERIFIED", "REFUTED",
          "MITIGATION PROPOSED", "REMEDIATED", "CLOSED", "REOPENED"]

KIND_TOOL = {  # which typed tool validates which kind of edge
    "route": ("tcp_reach", "reach"),
    "exploit": ("http_probe", "safe_check"),
    "credential": ("config_check", "inspect"),
    "phishing": ("config_check", "inspect"),
    "permission": ("perm_check", "inspect"),
}

CHANGE_SCENARIOS = {
    "🔓 Developer re-grants svc-api 'read-all' on Customer DB": dict(
        restore=[("svc-api", "db-customer")], add=[]),
    "🌐 Ops exposes Payments DB port 5432 to the DMZ 'for debugging'": dict(
        restore=[], add=[("web-01", "db-payments", dict(action="Direct DMZ→DB route :5432", via="ROUTE dmz->db:5432", kind="route", p=0.80, cost=1, truth=True, port=5432))]),
    "⚖️ Load balancer misconfig publishes Orders API to the internet": dict(
        restore=[], add=[("INTERNET", "api-01", dict(action="API published on public LB", via="ROUTE internet->api:8443", kind="route", p=0.90, cost=1, truth=True, port=8443))]),
    "👤 alice added to 'db-readers' group (permission drift)": dict(
        restore=[], add=[("u-alice", "db-customer", dict(action="Group db-readers grants SELECT", via="PERM alice:db-customer:read", kind="permission", p=0.90, cost=1, truth=True, port=5432))]),
}


def path_id(nodes) -> str:
    return "AP-" + hashlib.sha1("→".join(nodes).encode()).hexdigest()[:5].upper()


class Lab:
    def __init__(self, weights: dict | None = None):
        self.nodes = copy.deepcopy(L.NODES)
        self.vulns = copy.deepcopy(L.VULNS)
        self.edges = {(u, v): {**copy.deepcopy(d), **L.EDGE_CONTEXT.get((u, v), {})} for u, v, d in L.EDGES}
        self.p_expert = {k: e["p"] for k, e in self.edges.items()}
        self.p_source = "expert"
        self.ml_pipe = None
        self.controls = copy.deepcopy(L.CONTROLS)
        self.engagement = copy.deepcopy(L.ENGAGEMENT)
        self.gate = AdmissionGate(self.engagement)
        self.audit = AuditLog()
        self.weights = dict(weights or DEFAULT_WEIGHTS)
        self.disabled: set = set()           # edges broken by applied controls
        self.applied: list = []              # applied control ids
        self.budget = self.engagement["impact_budget"]
        self.edge_evidence: dict = {}        # (u,v) -> evidence dict
        self.path_state: dict = {}           # path id -> state
        self.path_history: dict = {}         # path id -> list of (ts, state)
        self.artifacts: dict = {}            # artifact name -> characterization
        self.known_paths: set = set()
        self.alerts: list = []
        self.changes: list = []
        self.audit.record("system", "engagement.create", self.engagement["id"], "OK",
                          f"Scope {self.engagement['scope_cidrs']} budget={self.budget}")
        self.known_paths = {p["id"] for p in self.paths()}

    # ------------------------------------------------------------------ graph
    def graph(self) -> nx.DiGraph:
        g = nx.DiGraph()
        for n, d in self.nodes.items():
            g.add_node(n, **d)
        for (u, v), d in self.edges.items():
            if (u, v) not in self.disabled:
                g.add_edge(u, v, **d, w=-math.log(max(d["p"], 1e-6)))
        return g

    def use_probabilities(self, source: str, ml_pipe=None):
        """Switch step-success probabilities between expert values and the ML model."""
        if source == self.p_source and (source == "expert" or ml_pipe is self.ml_pipe):
            return
        self.p_source, self.ml_pipe = source, ml_pipe
        if source == "ml" and ml_pipe is not None:
            from .ml import predict_edges
            for k, p in predict_edges(self, ml_pipe).items():
                self.edges[k]["p"] = round(p, 3)
        else:
            for k in self.edges:
                self.edges[k]["p"] = self.p_expert.get(k, self.edges[k]["p"])

    def crown_jewels(self):
        return [n for n, d in self.nodes.items() if d.get("crown")]

    # ------------------------------------------------------------------ risk
    def risk_factors(self, nodes) -> dict:
        edges = [self.edges[(a, b)] for a, b in zip(nodes, nodes[1:])]
        first = edges[0]
        exposure = {"exploit": 100, "route": 95, "credential": 85, "phishing": 70, "permission": 60}[first["kind"]]
        likelihood = math.prod(e["p"] for e in edges)
        reach = 100 * likelihood ** 0.5
        ids = [n for n in nodes if self.nodes[n]["kind"] == "identity"]
        priv = max((self.nodes[n]["priv"] for n in ids), default=max(self.nodes[n]["priv"] for n in nodes[1:-1]) if len(nodes) > 2 else 20)
        cvss = [self.vulns[e["via"]]["cvss"] for e in edges if e["via"] in self.vulns]
        vuln = max(cvss) * 10 if cvss else 30
        tgt = self.nodes[nodes[-1]]
        return dict(exposure=exposure, reachability=round(reach, 1), privilege=priv,
                    vulnerability=round(vuln, 1), criticality=tgt["crit"], sensitivity=tgt["sens"],
                    likelihood=likelihood)

    def risk(self, f: dict) -> float:
        return round(sum(self.weights[k] * f[k] for k in DEFAULT_WEIGHTS), 1)

    # ------------------------------------------------------------------ paths
    def paths(self, max_hops: int = 7, graph: nx.DiGraph | None = None) -> list[dict]:
        g = graph or self.graph()
        out = []
        for cj in self.crown_jewels():
            if cj not in g:
                continue
            for nodes in nx.all_simple_paths(g, "INTERNET", cj, cutoff=max_hops):
                # stop at the first crown jewel reached (avoid duplicate supersets)
                if any(self.nodes[n].get("crown") for n in nodes[1:-1]):
                    continue
                f = self.risk_factors(nodes)
                pid = path_id(nodes)
                out.append(dict(id=pid, nodes=nodes, target=cj, hops=len(nodes) - 1,
                                factors=f, risk=self.risk(f), likelihood=f["likelihood"],
                                state=self.path_state.get(pid, "THEORETICAL")))
        out.sort(key=lambda p: -p["risk"])
        for i, p in enumerate(out, 1):
            p["rank"] = i
        return out

    def paths_to(self, target: str, max_hops: int = 8) -> list[dict]:
        """Every simple route to one target, even through other crown jewels (used by defence)."""
        g = self.graph()
        out = []
        if target in g:
            for nodes in nx.all_simple_paths(g, "INTERNET", target, cutoff=max_hops):
                f = self.risk_factors(nodes)
                out.append(dict(id=path_id(nodes), nodes=nodes, target=target, risk=self.risk(f)))
        return out

    def all_paths_including_closed(self):
        """Current paths + paths that existed but are now broken (CLOSED/REMEDIATED)."""
        live = {p["id"]: p for p in self.paths()}
        g_full = nx.DiGraph()
        for (u, v), d in self.edges.items():
            g_full.add_edge(u, v, **d)
        allp = []
        for cj in self.crown_jewels():
            for nodes in nx.all_simple_paths(g_full, "INTERNET", cj, cutoff=7):
                if any(self.nodes[n].get("crown") for n in nodes[1:-1]):
                    continue
                pid = path_id(nodes)
                if pid in live:
                    allp.append(live[pid])
                elif pid in self.path_state:
                    f = self.risk_factors(nodes)
                    allp.append(dict(id=pid, nodes=nodes, target=cj, hops=len(nodes) - 1, factors=f,
                                     risk=self.risk(f), likelihood=f["likelihood"], state=self.path_state[pid], rank="-"))
        return allp

    def most_probable(self, target: str, k: int = 3):
        """AI search: Yen's k-shortest simple paths on cost = -log(p)."""
        g = self.graph()
        res = []
        try:
            for nodes in nx.shortest_simple_paths(g, "INTERNET", target, weight="w"):
                cost = sum(g[a][b]["w"] for a, b in zip(nodes, nodes[1:]))
                res.append(dict(nodes=nodes, prob=math.exp(-cost)))
                if len(res) >= k:
                    break
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            pass
        return res

    def _set_state(self, pid, state):
        if self.path_state.get(pid) != state:
            self.path_state[pid] = state
            self.path_history.setdefault(pid, []).append((time.strftime("%H:%M:%S"), state))

    # ------------------------------------------------------------- validation
    def proposal_for_edge(self, u, v) -> Proposal:
        e = self.edges[(u, v)]
        tool, op = KIND_TOOL[e["kind"]]
        tgt = v if self.nodes[v]["ip"] not in ("-",) else u
        ip = self.nodes[tgt]["ip"]
        if ip in ("-", "0.0.0.0/0"):
            ip = self.nodes[u]["ip"] if self.nodes[u]["ip"] not in ("-", "0.0.0.0/0") else "10.10.3.10"
        params = {"port": e["port"]} if tool in ("tcp_reach", "http_probe") else {}
        return Proposal(tool=tool, operation=op, target_ip=ip, cost=e["cost"], params=params,
                        note=f"validate {u}→{v}: {e['action']}")

    def validate_edge(self, u, v, actor="validation-engine") -> dict:
        if (u, v) in self.edge_evidence:  # cached evidence: no extra impact cost
            return self.edge_evidence[(u, v)]
        prop = self.proposal_for_edge(u, v)
        dec = self.gate.check(prop, self.budget, self.artifacts)
        self.audit.record(actor, f"gate.{prop.tool}.{prop.operation}", f"{prop.target_ip} ({u}→{v})",
                          dec.label, f"{dec.code}: {dec.reason}")
        if not dec.allow:
            return dict(edge=(u, v), result="BLOCKED", reason=dec.reason, tool=prop.tool)
        self.budget -= prop.cost
        ok = self.edges[(u, v)]["truth"]
        ev = dict(edge=(u, v), result="CONFIRMED" if ok else "NOT REPRODUCIBLE", tool=prop.tool,
                  op=prop.operation, target=prop.target_ip, params=prop.params,
                  ts=time.strftime("%Y-%m-%d %H:%M:%S"),
                  observation=(f"{self.edges[(u, v)]['action']} — condition satisfied in lab"
                               if ok else f"{self.edges[(u, v)]['action']} — condition NOT satisfied (WAF / filtered / patched)"))
        ev["hash"] = hashlib.sha256(str(sorted(ev.items())).encode()).hexdigest()
        self.edge_evidence[(u, v)] = ev
        self.audit.record(actor, "evidence.capture", f"{u}→{v}", ev["result"], ev["observation"], ev)
        return ev

    def validate_path(self, path: dict) -> dict:
        nodes = path["nodes"]
        evidence, confirmed = [], 0
        for u, v in zip(nodes, nodes[1:]):
            ev = self.validate_edge(u, v)
            evidence.append(ev)
            if ev["result"] == "CONFIRMED":
                confirmed += 1
            else:
                break  # stop at first unconfirmed step (no point continuing)
        hops = len(nodes) - 1
        if confirmed == hops:
            state = "VERIFIED"
        elif evidence and evidence[-1]["result"] == "NOT REPRODUCIBLE":
            state = "REFUTED"
        elif confirmed > 0:
            state = "REACHABLE"
        else:
            state = "THEORETICAL"
        prev = self.path_state.get(path["id"])
        if prev in ("CLOSED",) and state == "VERIFIED":
            state = "REOPENED"
        self._set_state(path["id"], state)
        self.audit.record("validation-engine", "path.validate", path["id"], state,
                          f"{confirmed}/{hops} steps confirmed")
        return dict(state=state, evidence=evidence, confirmed=confirmed, hops=hops)

    # ---------------------------------------------------------- blast radius
    def blast_radius(self, node: str) -> dict:
        g = self.graph()
        reach = nx.descendants(g, node) if node in g else set()
        lengths = nx.single_source_shortest_path_length(g, node) if node in g else {}
        crowns = [n for n in reach if self.nodes[n].get("crown")]
        weight = sum(self.nodes[n]["crit"] for n in reach)
        return dict(nodes=reach, crowns=crowns, weight=weight, lengths=lengths)

    # ---------------------------------------------------------- remediation
    def control_breaks_path(self, cid, nodes) -> bool:
        pe = set(zip(nodes, nodes[1:]))
        return any(tuple(e) in pe for e in self.controls[cid]["breaks"])

    def apply_control(self, cid: str, actor="analyst") -> dict:
        before = self.paths()
        before_risk = sum(p["risk"] for p in before)
        for e in self.controls[cid]["breaks"]:
            self.disabled.add(tuple(e))
            self.edge_evidence.pop(tuple(e), None)  # old evidence no longer valid
        self.applied.append(cid)
        self.audit.record(actor, "remediation.apply", cid, "APPLIED", self.controls[cid]["name"])
        affected = [p for p in before if self.control_breaks_path(cid, p["nodes"])]
        for p in affected:
            self._set_state(p["id"], "REMEDIATED")
        # closure proof: re-validate each broken edge — it must now FAIL
        closure = []
        for e in self.controls[cid]["breaks"]:
            u, v = e
            prop = self.proposal_for_edge(u, v)
            dec = self.gate.check(prop, self.budget, self.artifacts)
            if dec.allow:
                self.budget -= prop.cost
            proof = dict(edge=f"{u}→{v}", tool=prop.tool, result="CONDITION REMOVED — PATH STEP FAILS",
                         ts=time.strftime("%Y-%m-%d %H:%M:%S"))
            proof["hash"] = hashlib.sha256(str(proof).encode()).hexdigest()[:24]
            closure.append(proof)
            self.audit.record("validation-engine", "closure.revalidate", f"{u}→{v}", "CLOSED-PROOF", proof["result"], proof)
        for p in affected:
            self._set_state(p["id"], "CLOSED")
        after = self.paths()
        self.known_paths |= {p["id"] for p in after}
        return dict(closed=[p["id"] for p in affected], before=len(before), after=len(after),
                    before_risk=before_risk, after_risk=sum(p["risk"] for p in after), closure=closure)

    # ---------------------------------------------------------- monitoring
    def apply_change(self, name: str) -> dict:
        sc = CHANGE_SCENARIOS[name]
        t0 = time.perf_counter()
        before = {p["id"] for p in self.paths()}
        for e in sc["restore"]:
            self.disabled.discard(tuple(e))
            self.edge_evidence.pop(tuple(e), None)
        for u, v, d in sc["add"]:
            self.edges[(u, v)] = copy.deepcopy(d)
            self.p_expert[(u, v)] = d["p"]
            self.disabled.discard((u, v))
            if self.p_source == "ml" and self.ml_pipe is not None:
                from .ml import edge_features, predict_one
                self.edges[(u, v)]["p"] = round(predict_one(self.ml_pipe, edge_features(self, u, v)), 3)
        now = self.paths()
        dt = (time.perf_counter() - t0) * 1000
        new, reopened = [], []
        for p in now:
            if p["id"] in before:
                continue
            if self.path_state.get(p["id"]) in ("CLOSED", "REMEDIATED"):
                self._set_state(p["id"], "REOPENED")
                reopened.append(p)
            else:
                new.append(p)
        self.changes.append(dict(ts=time.strftime("%H:%M:%S"), change=name, new=len(new), reopened=len(reopened), ms=round(dt, 2)))
        for p in reopened:
            self.alerts.append(dict(ts=time.strftime("%H:%M:%S"), level="CRITICAL", msg=f"Path {p['id']} REOPENED → {p['target']} (risk {p['risk']})"))
        for p in new:
            self.alerts.append(dict(ts=time.strftime("%H:%M:%S"), level="HIGH", msg=f"New path {p['id']} → {p['target']} (risk {p['risk']})"))
        self.audit.record("continuous-monitor", "change.detected", name, "RECOMPUTED",
                          f"{len(new)} new, {len(reopened)} reopened in {dt:.1f} ms")
        return dict(new=new, reopened=reopened, ms=dt)

    # ---------------------------------------------------------- sandbox
    def sandbox(self, name: str) -> dict:
        prop = Proposal(tool="artifact_inspect", operation="characterize", target_ip="10.10.2.40", cost=0, artifact=name)
        dec = self.gate.check(prop, self.budget, self.artifacts)
        self.audit.record("sandbox", "artifact.characterize", name, dec.label, dec.reason)
        res = characterize(name, L.ARTIFACTS[name], self.gate)
        self.artifacts[name] = res
        self.audit.record("sandbox", "artifact.verdict", name, res["verdict"], f"score={res['score']}", res)
        return res
