"""Plotly visual helpers — dark 'cyber' theme."""
from __future__ import annotations

import plotly.graph_objects as go

from .lab import ZONES

C = dict(bg="#070B18", panel="#0F1530", grid="#1E2A4A", text="#E2E8F0", muted="#94A3B8",
         cyan="#22D3EE", violet="#A78BFA", pink="#F472B6", amber="#FBBF24", red="#F43F5E",
         green="#34D399", sky="#38BDF8", slate="#64748B", orange="#FB923C")

KIND_COLOR = dict(entry=C["red"], asset=C["cyan"], identity=C["violet"], resource=C["amber"])
KIND_SYMBOL = dict(entry="star", asset="circle", identity="diamond", resource="hexagon2")
STATE_COLOR = {
    "DETECTED": C["slate"], "THEORETICAL": C["slate"], "REACHABLE": C["amber"], "VERIFIED": C["red"],
    "REFUTED": C["violet"], "MITIGATION PROPOSED": C["cyan"], "REMEDIATED": C["sky"],
    "CLOSED": C["green"], "REOPENED": C["pink"],
}

ORDER = {
    "Internet": ["INTERNET"],
    "DMZ": ["mail-01", "vpn-gw", "web-01", "web-02", "print-01"],
    "Internal": ["wiki-01", "dev-ws-01", "api-02", "api-01", "monitor-01", "redis-01", "jenkins-01"],
    "Identity": ["u-bob", "u-alice", "svc-backup", "svc-api", "svc-ci", "adm-root"],
    "Data": ["idp-01", "db-payments", "db-customer", "backup-01"],
}


def layout_positions(nodes: dict) -> dict:
    pos = {}
    for zi, z in enumerate(ZONES):
        members = [n for n in ORDER.get(z, []) if n in nodes] + \
                  [n for n, d in nodes.items() if d["zone"] == z and n not in ORDER.get(z, [])]
        k = len(members)
        for i, n in enumerate(members):
            pos[n] = (zi * 2.2, (k - 1) / 2 - i if k > 1 else 0)
    return pos


def base_layout(fig, height=520, title=None):
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=C["text"], family="Inter, Segoe UI, sans-serif", size=15),
        height=height, margin=dict(l=10, r=10, t=40 if title else 10, b=10),
        title=dict(text=title, font=dict(size=15, color=C["text"])) if title else None,
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=C["muted"])),
    )
    fig.update_xaxes(gridcolor=C["grid"], zerolinecolor=C["grid"], color=C["muted"])
    fig.update_yaxes(gridcolor=C["grid"], zerolinecolor=C["grid"], color=C["muted"])
    return fig


def exposure_graph(lab, highlight_path=None, heat: dict | None = None, show_disabled=True,
                   hide_kinds=(), height=600, fail_edges=(), probe_edge=None, attacker=None):
    pos = layout_positions(lab.nodes)
    fig = go.Figure()
    # zone bands
    for zi, z in enumerate(ZONES):
        fig.add_shape(type="rect", x0=zi * 2.2 - 0.85, x1=zi * 2.2 + 0.85, y0=-4.2, y1=4.2,
                      fillcolor="rgba(34,211,238,0.035)" if zi % 2 == 0 else "rgba(167,139,250,0.035)",
                      line=dict(width=0), layer="below")
        fig.add_annotation(x=zi * 2.2, y=4.55, text=f"<b>{z.upper()}</b>", showarrow=False,
                           font=dict(color=C["muted"], size=14))
    hp = set(zip(highlight_path, highlight_path[1:])) if highlight_path else set()
    visible = {n for n, d in lab.nodes.items() if d["kind"] not in hide_kinds}
    for (u, v), d in lab.edges.items():
        if u not in visible or v not in visible:
            continue
        disabled = (u, v) in lab.disabled
        if disabled and not show_disabled:
            continue
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        on = (u, v) in hp
        failed = (u, v) in set(fail_edges)
        probing = probe_edge == (u, v)
        if heat is not None:
            on_heat = u in heat and v in heat
        color = (C["green"] if disabled else C["pink"] if on else
                 (C["orange"] if heat is not None and on_heat else "rgba(148,163,184,0.55)"))
        width = 4 if on else (2.5 if heat is not None and on_heat else 1.2)
        if failed:
            color, width = C["red"], 4
        elif probing:
            color, width = "#FFFFFF", 5
        fig.add_annotation(x=x1, y=y1, ax=x0, ay=y0, xref="x", yref="y", axref="x", ayref="y",
                           showarrow=True, arrowhead=2, arrowsize=1.1, arrowwidth=width,
                           arrowcolor=color, standoff=13, startstandoff=10, opacity=0.95 if (on or disabled) else 0.8)
        # invisible hover point at edge midpoint
    mx, my, mt = [], [], []
    for (u, v), d in lab.edges.items():
        if u in visible and v in visible and (show_disabled or (u, v) not in lab.disabled):
            mx.append((pos[u][0] + pos[v][0]) / 2)
            my.append((pos[u][1] + pos[v][1]) / 2)
            st = "BROKEN by control" if (u, v) in lab.disabled else f"p={d['p']:.2f}"
            mt.append(f"<b>{d['action']}</b><br>{u} → {v}<br>via {d['via']} ({d['kind']})<br>{st}")
    fig.add_trace(go.Scatter(x=mx, y=my, mode="markers", marker=dict(size=7, color="rgba(0,0,0,0)"),
                             hovertext=mt, hoverinfo="text", showlegend=False))
    for kind in ["entry", "asset", "identity", "resource"]:
        ns = [n for n, d in lab.nodes.items() if d["kind"] == kind and n in visible]
        if not ns:
            continue
        sizes, colors, lines = [], [], []
        for n in ns:
            base = 30 if lab.nodes[n].get("crown") or kind == "entry" else 20
            sizes.append(base)
            col = KIND_COLOR[kind]
            if heat is not None:
                if n in heat:
                    col = [C["red"], C["orange"], C["amber"], "#FDE68A"][min(heat[n], 3)]
                else:
                    col = "#1E293B"
            colors.append(col)
            lines.append(C["pink"] if highlight_path and n in highlight_path else "#0B1020")
        fig.add_trace(go.Scatter(
            x=[pos[n][0] for n in ns], y=[pos[n][1] for n in ns], mode="markers+text",
            marker=dict(size=sizes, color=colors, symbol=KIND_SYMBOL[kind],
                        line=dict(width=[3 if c == C["pink"] else 1.5 for c in lines], color=lines)),
            text=[("👑 " if lab.nodes[n].get("crown") else "") + n for n in ns], textposition="bottom center",
            textfont=dict(size=13, color=C["text"]),
            hovertext=[f"<b>{lab.nodes[n]['label']}</b><br>{n} · {lab.nodes[n]['ip']}<br>zone={lab.nodes[n]['zone']}"
                       f"<br>criticality={lab.nodes[n]['crit']} · sensitivity={lab.nodes[n]['sens']}"
                       f"<br>privilege={lab.nodes[n]['priv']} · owner={lab.nodes[n]['owner']}" for n in ns],
            hoverinfo="text", name={"entry": "Entry point", "asset": "Asset / host", "identity": "Identity",
                                    "resource": "👑 Crown jewel"}[kind]))
    if attacker and attacker in pos:
        ax_, ay_ = pos[attacker]
        fig.add_trace(go.Scatter(x=[ax_], y=[ay_], mode="markers", marker=dict(size=58, color="rgba(244,63,94,0.25)",
                                 line=dict(width=3, color=C["red"])), hoverinfo="skip", showlegend=False))
        fig.add_trace(go.Scatter(x=[ax_], y=[ay_ + 0.42], mode="text", text=["☠️"], textfont=dict(size=26),
                                 hoverinfo="skip", showlegend=False))
    base_layout(fig, height)
    fig.update_xaxes(visible=False, range=[-1, 9.9])
    fig.update_yaxes(visible=False, range=[-4.4, 4.9])
    fig.update_layout(legend=dict(orientation="h", y=-0.02, x=0.5, xanchor="center"), hoverlabel=dict(bgcolor=C["panel"]))
    return fig


def radar(factors: dict, weights: dict):
    keys = ["exposure", "reachability", "privilege", "vulnerability", "criticality", "sensitivity"]
    vals = [factors[k] for k in keys]
    fig = go.Figure()
    fig.add_trace(go.Scatterpolar(r=vals + [vals[0]], theta=[k.title() for k in keys] + ["Exposure"],
                                  fill="toself", fillcolor="rgba(244,114,182,0.25)",
                                  line=dict(color=C["pink"], width=2), name="Path factors"))
    fig.update_layout(polar=dict(bgcolor="rgba(0,0,0,0)",
                                 radialaxis=dict(range=[0, 100], gridcolor=C["grid"], color=C["muted"]),
                                 angularaxis=dict(gridcolor=C["grid"], color=C["text"])), showlegend=False)
    return base_layout(fig, 340)


def waterfall(factors: dict, weights: dict):
    keys = ["exposure", "reachability", "privilege", "vulnerability", "criticality", "sensitivity"]
    contrib = [round(weights[k] * factors[k], 1) for k in keys]
    fig = go.Figure(go.Waterfall(
        x=[f"{k.title()}<br>({weights[k]:.2f}×{factors[k]:.0f})" for k in keys] + ["<b>RISK</b>"],
        y=contrib + [0], measure=["relative"] * len(keys) + ["total"],
        connector=dict(line=dict(color=C["grid"])),
        increasing=dict(marker=dict(color=C["cyan"])), totals=dict(marker=dict(color=C["pink"])),
        text=[f"+{c}" for c in contrib] + [f"{sum(contrib):.1f}"], textposition="outside"))
    fig.update_yaxes(range=[0, 110])
    return base_layout(fig, 340)


def gauge(value, maxv, title, color=None, suffix=""):
    color = color or C["cyan"]
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=value, number=dict(suffix=suffix, font=dict(color=C["text"])),
        title=dict(text=title, font=dict(color=C["muted"], size=13)),
        gauge=dict(axis=dict(range=[0, maxv], tickcolor=C["muted"]), bar=dict(color=color),
                   bgcolor=C["panel"], borderwidth=0,
                   steps=[dict(range=[0, maxv * 0.33], color="#13203F"),
                          dict(range=[maxv * 0.33, maxv * 0.66], color="#18284D"),
                          dict(range=[maxv * 0.66, maxv], color="#1D305C")])))
    return base_layout(fig, 230)
