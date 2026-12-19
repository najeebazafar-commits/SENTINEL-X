"""
Constrained capability planner (classical AI planning).

State      : set of capabilities, e.g. {"on:INTERNET", "on:web-01", "on:svc-api"}
Action     : an edge u→v   PRE = {on:u}   ADD = {on:v}   cost = -log(p)
Search     : A* with an admissible heuristic
             h(s) = (min hops from any held node to goal) × (cheapest edge cost)
Constraints: max plan length (2–N steps) and remaining impact budget.
Recovery   : when a step fails validation, the capability it was meant to
             prove AND every capability planned on top of it is invalidated,
             the failed action is banned, and the planner re-plans from the
             last *verified* state.
"""
from __future__ import annotations

import heapq
import itertools
import math

import networkx as nx


def plan(lab, goal: str, start_caps: frozenset, banned: set, max_steps: int = 6, budget: int | None = None):
    g = lab.graph()
    budget = lab.budget if budget is None else budget
    min_w = min((d["w"] for _, _, d in g.edges(data=True)), default=0.01)
    rev = g.reverse(copy=False)
    dist_to_goal = nx.single_source_shortest_path_length(rev, goal) if goal in rev else {}

    def h(caps):
        held = [c[3:] for c in caps]
        d = min((dist_to_goal.get(n, math.inf) for n in held), default=math.inf)
        return d * min_w

    counter = itertools.count()
    start = frozenset(start_caps)
    frontier = [(h(start), next(counter), 0.0, start, [], 0)]
    seen = {}
    expanded = 0
    while frontier:
        f, _, gcost, caps, steps, spent = heapq.heappop(frontier)
        if f"on:{goal}" in caps:
            return dict(steps=steps, prob=math.exp(-gcost), expanded=expanded, cost=spent)
        if seen.get(caps, math.inf) <= gcost:
            continue
        seen[caps] = gcost
        expanded += 1
        if len(steps) >= max_steps:
            continue
        for c in caps:
            u = c[3:]
            if u not in g:
                continue
            for v in g.successors(u):
                if f"on:{v}" in caps or (u, v) in banned:
                    continue
                d = g[u][v]
                c_imp = 0 if (u, v) in lab.edge_evidence else d["cost"]
                if spent + c_imp > budget:
                    continue
                nc = caps | {f"on:{v}"}
                ng = gcost + d["w"]
                heapq.heappush(frontier, (ng + h(nc), next(counter), ng, nc, steps + [(u, v)], spent + c_imp))
    return None


def execute_with_recovery(lab, goal: str, max_steps: int = 6, inject_fail: set | None = None, max_replans: int = 8):
    """Plan → validate each step → on failure invalidate + re-plan. Returns a trace."""
    inject_fail = inject_fail or set()
    verified = frozenset({"on:INTERNET"})
    derived = {}   # capability -> capability it was derived from
    banned, trace = set(), []
    for attempt in range(1, max_replans + 1):
        p = plan(lab, goal, verified, banned, max_steps)
        if p is None:
            trace.append(dict(type="nogoal", attempt=attempt, msg="No admissible plan remains under scope/budget/step constraints."))
            lab.audit.record("planner", "plan.exhausted", goal, "NO-PLAN", f"attempt {attempt}")
            return dict(success=False, trace=trace, verified=verified)
        trace.append(dict(type="plan", attempt=attempt, steps=p["steps"], prob=p["prob"], expanded=p["expanded"]))
        lab.audit.record("planner", "plan.propose", goal, "PROPOSED",
                         " → ".join([p["steps"][0][0]] + [v for _, v in p["steps"]]) if p["steps"] else "-")
        assumed = [f"on:{v}" for _, v in p["steps"]]
        failed = False
        for i, (u, v) in enumerate(p["steps"]):
            if f"on:{v}" in verified:
                continue
            if (u, v) in inject_fail:
                ev = dict(result="NOT REPRODUCIBLE", reason="(injected failure for experiment E4)")
            else:
                ev = lab.validate_edge(u, v, actor="planner")
            if ev["result"] == "CONFIRMED":
                verified = verified | {f"on:{v}"}
                derived[f"on:{v}"] = f"on:{u}"
                trace.append(dict(type="ok", attempt=attempt, edge=(u, v), action=lab.edges[(u, v)]["action"]))
            else:
                invalid = assumed[i:]
                banned.add((u, v))
                trace.append(dict(type="fail", attempt=attempt, edge=(u, v), action=lab.edges[(u, v)]["action"],
                                  result=ev["result"], invalidated=invalid))
                lab.audit.record("planner", "capability.invalidate", f"{u}→{v}", "INVALIDATED",
                                 f"removed {invalid}; re-planning from verified state")
                failed = True
                break
        if not failed:
            trace.append(dict(type="goal", attempt=attempt, msg=f"Goal on:{goal} VERIFIED under lab conditions."))
            lab.audit.record("planner", "plan.goal", goal, "VERIFIED", f"after {attempt} plan(s)")
            return dict(success=True, trace=trace, verified=verified)
    return dict(success=False, trace=trace, verified=verified)
