"""
SENTINEL-X 2.0 — Continuous Attack-Path Validation & Exposure Control
Streamlit dashboard.  Run:  streamlit run app.py
"""
from __future__ import annotations

import json
import random
import time

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from sentinelx import experiments as E
from sentinelx import ml, optimizer, planner
from sentinelx.engine import CHANGE_SCENARIOS, DEFAULT_WEIGHTS, Lab
from sentinelx.gate import TYPED_TOOLS, Proposal
from sentinelx.lab import ARTIFACTS, FUN_FACTS
from sentinelx.viz import C, STATE_COLOR, base_layout, exposure_graph, gauge, radar, waterfall

st.set_page_config(page_title="SENTINEL-X 2.0", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

# ============================================================== styling
st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;800&family=JetBrains+Mono:wght@400;600&display=swap');
html, body, [class*="css"] {{ font-family: 'Inter', sans-serif; }}
html {{ font-size: 18px; }}
.stMarkdown p, .stMarkdown li, .stCaption, label, .stMarkdown td {{ font-size: 1.05rem !important; }}
section[data-testid="stSidebar"] div[role="radiogroup"] label {{ padding: 7px 10px; border-radius: 10px; margin: 2px 0; }}
section[data-testid="stSidebar"] div[role="radiogroup"] label p {{ font-size: 1.08rem !important; font-weight: 600; }}
section[data-testid="stSidebar"] div[role="radiogroup"] label:hover {{ background: rgba(34,211,238,.10); }}
section[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {{ background: linear-gradient(90deg, rgba(34,211,238,.22), rgba(167,139,250,.18)); }}
.todo {{ border:2px solid {C['amber']}; background:rgba(251,191,36,.08); border-radius:14px; padding:12px 18px; margin:0 0 16px 0; font-size:1.1rem; }}
.todo b.t {{ color:{C['amber']}; font-size:1.15rem; }}
.tour-card {{ background:linear-gradient(180deg,#111a38,#0c1330); border:1px solid #2a3a63; border-radius:18px; padding:22px 26px; margin:10px 0; }}
.tour-card h2 {{ margin:0 0 8px 0; }}
.tour-card .why {{ font-size:1.15rem; color:{C['text']}; line-height:1.6; }}
.result {{ border-left:6px solid {C['green']}; background:rgba(52,211,153,.08); border-radius:0 14px 14px 0; padding:14px 18px; font-size:1.15rem; margin:10px 0; }}
.result.bad {{ border-color:{C['red']}; background:rgba(244,63,94,.08); }}
.stepper {{ display:flex; gap:6px; margin:6px 0 12px 0; flex-wrap:wrap; }}
.stepper span {{ flex:1; min-width:70px; text-align:center; padding:7px 4px; border-radius:10px; font-size:.85rem; font-weight:700; background:#0d1430; color:{C['muted']}; border:1px solid #22304f; }}
.stepper span.done {{ background:rgba(52,211,153,.18); color:{C['green']}; border-color:{C['green']}; }}
.stepper span.now {{ background:linear-gradient(90deg,{C['cyan']},{C['violet']}); color:#04121a; border-color:transparent; }}
.kpi .v {{ font-size:2rem !important; }} .kpi .l {{ font-size:.85rem !important; }} .kpi .s {{ font-size:.9rem !important; }}
.stButton button {{ font-size:1.05rem; padding:.55rem 1rem; font-weight:700; }}
.stApp {{ background: radial-gradient(1200px 600px at 10% -10%, #14204a 0%, {C['bg']} 55%) fixed; }}
section[data-testid="stSidebar"] {{ background: linear-gradient(180deg,#0B1124 0%,#070B18 100%); border-right:1px solid #1E2A4A; }}
.hero {{ padding: 22px 26px; border-radius: 18px; border: 1px solid #22304f;
        background: linear-gradient(135deg, rgba(34,211,238,.10), rgba(167,139,250,.10) 50%, rgba(244,114,182,.10)); margin-bottom: 14px; }}
.hero h1 {{ font-size: 2.5rem; font-weight: 800; margin: 0; line-height:1.1;
           background: linear-gradient(90deg,{C['cyan']},{C['violet']},{C['pink']}); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }}
.hero p {{ color:{C['muted']}; margin:.35rem 0 0 0; font-size:1.02rem; }}
.kpi {{ background: linear-gradient(180deg,#111a38,#0c1330); border:1px solid #1f2b4d; border-radius:14px; padding:14px 16px; height:100%;
        box-shadow: 0 0 0 1px rgba(34,211,238,.03), 0 8px 24px rgba(0,0,0,.25); }}
.kpi .v {{ font-size:1.75rem; font-weight:800; color:{C['text']}; }}
.kpi .l {{ font-size:.78rem; text-transform:uppercase; letter-spacing:.08em; color:{C['muted']}; }}
.kpi .s {{ font-size:.78rem; color:{C['cyan']}; }}
.chip {{ display:inline-block; padding:6px 14px; border-radius:999px; margin:3px 4px 3px 0; font-weight:700; font-size:.82rem;
         border:1px solid #2a3a63; color:{C['muted']}; background:#0d1430; }}
.chip.on {{ color:#04121a; background: linear-gradient(90deg,{C['cyan']},{C['violet']}); border-color:transparent; box-shadow:0 0 14px rgba(34,211,238,.45); }}
.badge {{ display:inline-block; padding:3px 10px; border-radius:8px; font-weight:700; font-size:.78rem; color:#06101c; }}
.card {{ background:#0e1532; border:1px solid #1f2b4d; border-radius:14px; padding:14px 16px; margin-bottom:10px; }}
.card h4 {{ margin:0 0 6px 0; }}
.fact {{ background: linear-gradient(135deg, rgba(251,191,36,.10), rgba(244,114,182,.08)); border:1px solid #4a3b1a;
         border-radius:14px; padding:12px 16px; color:{C['text']}; }}
.step {{ border-left:4px solid {C['cyan']}; padding:8px 12px; margin:6px 0; background:#0d1430; border-radius:0 10px 10px 0; }}
.step.fail {{ border-color:{C['red']}; }} .step.ok {{ border-color:{C['green']}; }} .step.plan {{ border-color:{C['violet']}; }}
.mono {{ font-family:'JetBrains Mono', monospace; font-size:.82rem; }}
.big-allow {{ font-size:2rem; font-weight:800; color:{C['green']}; }} .big-refuse {{ font-size:2rem; font-weight:800; color:{C['red']}; }}
@keyframes pulse {{ 0% {{box-shadow:0 0 0 0 rgba(244,114,182,.7)}} 70% {{box-shadow:0 0 0 12px rgba(244,114,182,0)}} 100% {{box-shadow:0 0 0 0 rgba(244,114,182,0)}} }}
.alert {{ animation:pulse 1.8s infinite; border:1px solid {C['pink']}; border-radius:12px; padding:10px 14px; background:rgba(244,114,182,.08); margin:6px 0; }}
div[data-testid="stMetricValue"] {{ color:{C['text']}; }}
</style>
""", unsafe_allow_html=True)


def badge(state):
    return f"<span class='badge' style='background:{STATE_COLOR.get(state, C['slate'])}'>{state}</span>"


def kpi(col, label, value, sub=""):
    col.markdown(f"<div class='kpi'><div class='l'>{label}</div><div class='v'>{value}</div><div class='s'>{sub}</div></div>",
                 unsafe_allow_html=True)


def md2html(t):
    import re
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    return re.sub(r"\*(.+?)\*", r"<i>\1</i>", t)


def fact(text):
    text = md2html(text)
    st.markdown(f"<div class='fact'>💡 <b>Fun fact</b> — {text}</div>", unsafe_allow_html=True)


def path_str(nodes):
    return " → ".join(nodes)


# ============================================================== state
if "lab" not in st.session_state:
    st.session_state.lab = Lab()
    st.session_state.fact_i = random.randrange(len(FUN_FACTS))
lab: Lab = st.session_state.lab

@st.cache_resource(show_spinner="🤖 Training ML models (first run only, ~10 s)…")
def get_ml():
    return ml.train_all()


# ============================================================== sidebar
with st.sidebar:
    st.markdown(f"<h2 style='margin-bottom:0;background:linear-gradient(90deg,{C['cyan']},{C['pink']});"
                "-webkit-background-clip:text;-webkit-text-fill-color:transparent;font-weight:800'>🛡️ SENTINEL-X 2.0</h2>"
                f"<div style='color:{C['muted']};font-size:.85rem'>Attack-Path Validation & Exposure Control</div>",
                unsafe_allow_html=True)
    st.markdown(f"<div class='todo' style='font-size:.95rem;margin-top:10px'>👋 <b>New here?</b> Start with <b>🧭 Guided Tour</b>. "
                "It walks you through the whole project one click at a time.</div>", unsafe_allow_html=True)
    PAGES = ["🧭 Guided Tour (start here)", "🛰️ Mission Control", "🔴 Live Attack Mode", "🎯 Engagement & Scope", "🗺️ Exposure Graph", "⚔️ Attack Paths",
             "🧠 AI Planner", "🤖 ML Predictor", "🚦 Admission Gate", "🧪 Artifact Sandbox", "💥 Blast Radius",
             "🔧 Control Optimizer", "📡 Continuous Monitor", "📜 Evidence & Audit", "📊 Experiments", "🏆 Novelty & About"]
    page = st.radio("Navigate", PAGES, label_visibility="collapsed")
    st.divider()
    src = st.radio("🎲 Step probabilities come from", ["👤 Expert estimates", "🤖 ML model"], key="p_src",
                   help="Switch the whole platform (paths, AI planner, risk) to probabilities predicted by the trained ML model.")
    if src.startswith("🤖"):
        _m = get_ml()
        _pipe = _m["fitted"][_m["best"]]["pipe"]
        lab.use_probabilities("ml", _pipe)
        if "live_lab" in st.session_state:
            st.session_state.live_lab.use_probabilities("ml", _pipe)
        st.caption(f"Using **{_m['best']}** (test ROC-AUC {_m['results'].iloc[0]['Test ROC-AUC']:.2f})")
    else:
        lab.use_probabilities("expert")
        if "live_lab" in st.session_state:
            st.session_state.live_lab.use_probabilities("expert")
    st.divider()
    used = lab.engagement["impact_budget"] - lab.budget
    st.markdown(f"**Impact budget** &nbsp; `{lab.budget}/{lab.engagement['impact_budget']}` left")
    st.progress(max(lab.budget, 0) / lab.engagement["impact_budget"])
    with st.expander("⚖️ Risk weights (research parameters)"):
        w = {}
        for k, v in DEFAULT_WEIGHTS.items():
            w[k] = st.slider(k.title(), 0.0, 0.5, float(lab.weights[k]), 0.05, key=f"w_{k}")
        tot = sum(w.values()) or 1
        lab.weights = {k: v / tot for k, v in w.items()}
        st.caption("Weights are auto-normalised to sum to 1.")
    if st.button("🔄 Reset lab to baseline", width="stretch"):
        st.session_state.lab = Lab()
        st.rerun()
    st.divider()
    st.markdown(f"<div class='fact' style='font-size:.85rem'>{md2html(FUN_FACTS[st.session_state.fact_i])}</div>", unsafe_allow_html=True)
    if st.button("🎲 Another fun fact", width="stretch"):
        st.session_state.fact_i = (st.session_state.fact_i + 1) % len(FUN_FACTS)
        st.rerun()
    st.caption("🔒 Synthetic lab only — no real targets, credentials or data.")

paths = lab.paths()
crowns = lab.crown_jewels()


def hero(title, subtitle):
    first, _, rest = title.partition(" ")
    if rest and not first.isascii():
        title = f"<span style='-webkit-text-fill-color:initial'>{first}</span> {rest}"
    st.markdown(f"<div class='hero'><h1>{title}</h1><p>{subtitle}</p></div>", unsafe_allow_html=True)
    tip = PAGE_HELP.get(page)
    if tip:
        st.markdown(f"<div class='todo'><b class='t'>👉 What to do here:</b> {tip}</div>", unsafe_allow_html=True)


PAGE_HELP = {
    "🛰️ Mission Control": "This is the overview screen. Just read the numbers. They change as you use the other pages (for example, after you test or fix paths).",
    "🔴 Live Attack Mode": "Keep the target as <b>db-customer</b> → press <b>▶️ Launch attack</b> and watch the hacker move. Then press <b>🛡️ Defend & replay</b> to see it get blocked.",
    "🎯 Engagement & Scope": "Nothing to click. This page shows the <b>rules</b>: what we may test, what is forbidden, and the impact budget.",
    "🗺️ Exposure Graph": "<b>Hover</b> your mouse over any circle or arrow to see what it is. Try the <b>Hide identities</b> switch. The tabs below list assets, bugs and accounts.",
    "⚔️ Attack Paths": "Press <b>🧪 Validate ALL paths</b>. Then pick a path in <b>🔎 Inspect path</b> to see it on the map and why its risk is high.",
    "🧠 AI Planner": "Choose a goal → press <b>▶️ Plan & validate</b>. Watch the AI plan, hit a dead end, and re-plan another route.",
    "🤖 ML Predictor": "Read the model scoreboard (tab 1). Then open <b>🎛️ Try it yourself</b> and move the sliders to see the prediction change live. "
                       "Finally press <b>🔁 Switch platform to ML</b> in tab 4 and see how the attack ranking changes.",
    "🚦 Admission Gate": "Change <b>Target IP</b> to <b>8.8.8.8</b> (or the port to <b>22; rm -rf /</b>) → press <b>🚦 Submit to gate</b>. It gets refused. Then open the second tab.",
    "🧪 Artifact Sandbox": "Pick <b>deploy.sh</b> → press <b>📦 Characterize</b>. The sandbox finds the hidden backdoor.",
    "💥 Blast Radius": "Choose any node in the box. The map lights up everything an attacker would reach from there.",
    "🔧 Control Optimizer": "Look at the pink vs grey curve (smart fixes vs normal fixes). Then press <b>🛠️ Apply control</b> or <b>⚡ Apply whole recommended plan</b>.",
    "📡 Continuous Monitor": "First apply a fix in the Control Optimizer. Then come here, pick a change and press <b>⚡ Inject change</b>. Watch the REOPENED alert.",
    "📜 Evidence & Audit": "Press <b>🕵️ Tamper with that record</b>. Integrity changes to <b>BROKEN</b>, which proves the log can't be secretly edited. Reset the lab afterwards.",
    "📊 Experiments": "Click each tab (E1 … E7). These are the results to put in your report.",
    "🏆 Novelty & About": "Read this before your viva: what's new compared with RECONGUARD, and the architecture diagram.",
}



# ============================================================== GUIDED TOUR
if page == "🧭 Guided Tour (start here)":
    if "tour_lab" not in st.session_state:
        st.session_state.tour_lab = Lab()
        st.session_state.tour_step = 0
        st.session_state.tour_res = {}
    T: Lab = st.session_state.tour_lab
    stp = st.session_state.tour_step
    R = st.session_state.tour_res
    STEPS = ["Meet", "Map", "Routes", "Test", "AI Hacker", "Safety", "Fix", "Drift", "Proof"]
    hero("🧭 Guided Tour", "One step at a time. Read the box, press the big button, see what happens, then press <b>Next ➜</b>.")
    st.markdown("<div class='stepper'>" + "".join(
        f"<span class='{'now' if i == stp else 'done' if i < stp else ''}'>{i + 1}. {n}</span>" for i, n in enumerate(STEPS)) + "</div>",
        unsafe_allow_html=True)
    st.progress((stp + 1) / len(STEPS))

    def card(title, why):
        st.markdown(f"<div class='tour-card'><h2>{title}</h2><div class='why'>{why}</div></div>", unsafe_allow_html=True)

    def result(text, bad=False):
        st.markdown(f"<div class='result {'bad' if bad else ''}'>{text}</div>", unsafe_allow_html=True)

    if stp == 0:
        card("Step 1 · What is SENTINEL-X? 🛡️",
             "Imagine a company with websites, servers, staff accounts and databases. Hackers rarely break into the "
             "important database directly. They go <b>step by step</b>: website → hidden password → account → database.<br><br>"
             "That chain is called an <b>attack path</b>. SENTINEL-X uses AI to:<br>"
             "&nbsp;&nbsp;1️⃣ <b>find</b> every path to the important data,<br>&nbsp;&nbsp;2️⃣ <b>test</b> which ones are real,<br>"
             "&nbsp;&nbsp;3️⃣ pick the <b>fewest fixes</b> that block them all,<br>&nbsp;&nbsp;4️⃣ <b>prove</b> they're closed and <b>alert</b> if they reopen.<br><br>"
             "🔒 Everything happens in a <b>fake (synthetic) company</b>. Nothing real is touched.")
        result("👉 Press <b>Next ➜</b> to meet our fake company.")
    elif stp == 1:
        card("Step 2 · Meet the company 🏢",
             "This is the company network. Columns go from the <b>Internet</b> (left) to the <b>Data</b> (right).<br>"
             "🔵 circles = servers · 🟣 diamonds = user / service accounts · 🟡 hexagons = <b>crown jewels</b> (the most valuable systems).<br>"
             "Each arrow means <i>'an attacker who controls this can get to that'</i>.")
        if st.button("🔍 Scan the company", type="primary"):
            R["scan"] = True
        if R.get("scan"):
            m = st.columns(4)
            kpi(m[0], "Servers & databases", sum(1 for n in T.nodes.values() if n["kind"] in ("asset", "resource")))
            kpi(m[1], "Accounts", sum(1 for n in T.nodes.values() if n["kind"] == "identity"))
            kpi(m[2], "Security bugs found", len(T.vulns))
            kpi(m[3], "Crown jewels", len(T.crown_jewels()), "👑")
            st.plotly_chart(exposure_graph(T, height=560), key="t_map")
            result("✅ Scan done. Hover over any circle to see what it is. A normal tool would stop here with a list of 14 bugs. "
                   "<b>We go further.</b> Press <b>Next ➜</b>.")
    elif stp == 2:
        card("Step 3 · Find the attack routes 🗺️",
             "Now the AI connects the dots: starting from the Internet, which <b>chains of steps</b> reach a crown jewel?")
        if st.button("🧠 Find all attack routes", type="primary"):
            R["routes"] = True
        if R.get("routes"):
            tp = T.paths()
            result(f"⚠️ Found <b>{len(tp)} attack routes</b> to the 3 crown jewels. The top one has risk <b>{tp[0]['risk']}/100</b>.", bad=True)
            st.dataframe(pd.DataFrame([dict(Rank=p["rank"], Target="👑 " + p["target"], Steps=p["hops"], Risk=p["risk"],
                                            Route=path_str(p["nodes"])) for p in tp]), hide_index=True,
                         column_config={"Risk": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%.1f")})
            st.plotly_chart(exposure_graph(T, highlight_path=tp[0]["nodes"], height=480), key="t_routes")
            result("🎯 The pink route is the most dangerous one. Interesting fact: the bug with the <b>highest severity score (9.8)</b> isn't on ANY route, "
                   "so fixing it first would waste time. Press <b>Next ➜</b>.")
    elif stp == 3:
        card("Step 4 · Are these routes real? 🧪",
             "A route on a map isn't proof. SENTINEL-X <b>safely tests every step</b> using read-only checks "
             "(is this port open? does this account really have this permission?). No hacking, just checking.")
        if st.button("🧪 Test every route", type="primary"):
            with st.spinner("Testing each step safely…"):
                for p in T.paths():
                    T.validate_path(p)
                time.sleep(0.6)
            R["test"] = True
        if R.get("test"):
            tp = T.paths()
            real = [p for p in tp if p["state"] == "VERIFIED"]
            fake = [p for p in tp if p["state"] == "REFUTED"]
            m = st.columns(2)
            kpi(m[0], "🔴 Real routes", len(real), "proven in the lab")
            kpi(m[1], "🟣 Fake routes", len(fake), "looked possible, but aren't")
            st.write("")
            for p in fake:
                bad_edge = next(((a, b) for a, b in zip(p["nodes"], p["nodes"][1:])
                                 if T.edge_evidence.get((a, b), {}).get("result") == "NOT REPRODUCIBLE"), None)
                if bad_edge:
                    result(f"🟣 Fake route caught: <b>{path_str(p['nodes'])}</b>. The step <b>{T.edges[bad_edge]['action']}</b> "
                           f"doesn't actually work in the lab. Normal tools would have raised a <b>false alarm</b> here.")
            result(f"✅ {len(real)} routes are real and need fixing. Press <b>Next ➜</b> to watch the AI hacker use one.")
    elif stp == 4:
        card("Step 5 · Watch the AI hacker ☠️",
             "Our AI thinks like an attacker. It uses <b>A* search</b> (a classic AI algorithm) to plan the most likely route to the "
             "<b>Customer Database</b>. If a step fails, it throws away that plan and <b>re-plans</b>.")
        if st.button("▶️ Launch the AI attack", type="primary"):
            L2 = Lab()
            res = planner.execute_with_recovery(L2, "db-customer", 7)
            gph, logbox = st.empty(), st.empty()
            lines, visited, fails, chain, at = [], {"INTERNET": 0}, [], ["INTERNET"], "INTERNET"
            for i, t in enumerate(res["trace"]):
                if t["type"] == "plan":
                    route = [t["steps"][0][0]] + [v for _, v in t["steps"]]
                    lines.append(f"🧠 <b>AI plan #{t['attempt']}:</b> {path_str(route)}")
                elif t["type"] == "ok":
                    u, v = t["edge"]
                    at = v
                    visited[v] = 0
                    chain = chain[:chain.index(u) + 1] + [v] if u in chain else chain
                    lines.append(f"✅ {u} → {v}: <i>{t['action']}</i>, <b>worked</b>")
                elif t["type"] == "fail":
                    fails.append(t["edge"])
                    lines.append(f"❌ {t['edge'][0]} → {t['edge'][1]}: <i>{t['action']}</i>, <b>dead end!</b> AI re-plans…")
                gph.plotly_chart(exposure_graph(L2, highlight_path=chain if len(chain) > 1 else None, heat=visited,
                                                fail_edges=fails, attacker=at, height=500), key=f"t_atk_{i}")
                logbox.markdown("<div class='tour-card' style='font-size:1.05rem;line-height:1.8'>" + "<br>".join(lines) + "</div>",
                                unsafe_allow_html=True)
                time.sleep(1.0)
            R["attack"] = dict(chain=chain, fails=len(fails))
        if R.get("attack"):
            a = R["attack"]
            result(f"🚨 <b>Breach simulated!</b> The AI reached 👑 db-customer via <b>{path_str(a['chain'])}</b> after hitting "
                   f"{a['fails']} dead end. This is exactly the kind of route SENTINEL-X helps you block. Press <b>Next ➜</b>.", bad=True)
    elif stp == 5:
        card("Step 6 · The safety guard 🚦",
             "An attacking AI could be dangerous, so every action must pass a <b>deterministic gate</b>, a strict rule-checker "
             "that no AI can override. Let's try to make the system do something it shouldn't.")
        c = st.columns(3)
        tests = {
            "🌍 Scan Google's server (8.8.8.8)": Proposal("tcp_reach", "reach", "8.8.8.8", 1, {"port": 53}),
            "💣 Run a real exploit": Proposal("http_probe", "exploit_rce", "10.10.1.12", 2, {"port": 80}),
            "🐍 Sneak a command into the port": Proposal("tcp_reach", "reach", "10.10.1.11", 1, {"port": "22; rm -rf /"}),
        }
        for col, (lbl, prop) in zip(c, tests.items()):
            if col.button(lbl, width="stretch"):
                d = T.gate.check(prop, T.budget, T.artifacts)
                T.audit.record("tour", f"gate.{prop.tool}.{prop.operation}", prop.target_ip, d.label, d.reason)
                R.setdefault("gate", {})[lbl] = d
        ok_prop = Proposal("tcp_reach", "reach", "10.10.1.11", 1, {"port": 443})
        if st.button("✅ Safe check: is port 443 open on our own web server?"):
            R.setdefault("gate", {})["✅ Safe check (in scope)"] = T.gate.check(ok_prop, T.budget, T.artifacts)
        for lbl, d in R.get("gate", {}).items():
            result(f"{lbl} → <b>{'✅ ALLOWED' if d.allow else '⛔ REFUSED'}</b> · {d.reason}", bad=not d.allow)
        if R.get("gate"):
            result("👉 Dangerous = refused, safe = allowed. Press <b>Next ➜</b>.")
    elif stp == 6:
        card("Step 7 · Fix it the smart way 🔧",
             "There are 18 possible fixes. Fixing bugs from the highest severity score down is the usual habit. "
             "SENTINEL-X instead picks the <b>fewest fixes that block every route</b> (an AI optimisation called <b>Set Cover</b>).")
        tp = T.paths()
        if tp:
            g, gcurve = optimizer.greedy_plan(T, tp)
            cv, ccurve = optimizer.cvss_first_plan(T, tp)
            if st.button("🧮 Calculate the smartest fix plan", type="primary"):
                R["plan"] = True
            if R.get("plan"):
                m = st.columns(2)
                kpi(m[0], "SENTINEL-X needs", f"{len(g)} fixes", f"effort {sum(x['effort'] for x in g)}")
                kpi(m[1], "Normal method needs", f"{len(cv)} fixes", f"effort {sum(x['effort'] for x in cv)}")
                fig = go.Figure()
                fig.add_trace(go.Scatter(x=[c[1] for c in gcurve], y=[c[2] for c in gcurve], name="SENTINEL-X", mode="lines+markers",
                                         line=dict(color=C["pink"], width=5, shape="hv")))
                fig.add_trace(go.Scatter(x=[c[1] for c in ccurve], y=[c[2] for c in ccurve], name="Fix highest score first", mode="lines+markers",
                                         line=dict(color=C["slate"], width=3, dash="dot", shape="hv")))
                fig.update_layout(xaxis_title="Work done", yaxis_title="Remaining risk")
                st.plotly_chart(base_layout(fig, 340, "Risk drops much faster with SENTINEL-X"), key="t_curve")
                st.dataframe(pd.DataFrame(g)[["control", "name", "paths_broken"]], hide_index=True)
                if st.button("🛠️ Apply these fixes", type="primary"):
                    for x in g:
                        T.apply_control(x["control"], actor="tour")
                    st.rerun()
        else:
            result(f"✅ <b>All routes are CLOSED!</b> Fixes applied: {', '.join(T.applied)}. Each fix was re-tested and proven to work.")
            st.plotly_chart(exposure_graph(T, height=480), key="t_closed")
            result("Green arrows = blocked connections. Press <b>Next ➜</b>.")
    elif stp == 7:
        card("Step 8 · Someone makes a mistake 📡",
             "Weeks later, a developer accidentally gives an account its old powerful permission back. Real companies get breached "
             "this way all the time. Does SENTINEL-X notice?")
        if not T.applied:
            st.warning("Go back to Step 7 and apply the fixes first.")
        elif st.button("😬 Simulate the mistake", type="primary"):
            R["drift"] = T.apply_change("🔓 Developer re-grants svc-api 'read-all' on Customer DB")
        if R.get("drift"):
            d = R["drift"]
            for p in d["reopened"]:
                st.markdown(f"<div class='alert'><b>🔴 CRITICAL ALERT</b> — route {p['id']} to 👑 {p['target']} has <b>REOPENED</b>: "
                            f"{path_str(p['nodes'])}</div>", unsafe_allow_html=True)
            result(f"✅ Detected in <b>{d['ms']:.1f} milliseconds</b>. The security team knows exactly which route came back and why.")
    elif stp == 8:
        card("Step 9 · Proof & summary 📜",
             "Every action in this tour was written to a <b>tamper-proof log</b>. Each record is locked to the previous one with "
             "SHA-256 hashing (the same idea used in blockchains).")
        if st.button("🔐 Verify the log", type="primary"):
            R["proof"] = T.audit.verify()
        if R.get("proof"):
            ok, _ = R["proof"]
            result(f"{'✅ Log is INTACT' if ok else '❌ Log was tampered'}: <b>{len(T.audit.entries)}</b> records sealed.")
            st.markdown("### 🏁 What you just saw")
            st.markdown(f"""
| Step | What SENTINEL-X did |
|---|---|
| Map | Turned **{len(T.vulns)} bugs** + accounts + servers into one graph |
| Routes | AI found **9 attack routes** to the crown jewels |
| Test | Proved which routes are **real** and caught the **fake** one |
| AI hacker | A* planner attacked, failed, **re-planned** and got in |
| Safety | The gate **refused** every dangerous action |
| Fix | Blocked everything with **far fewer fixes** than the normal method |
| Drift | Spotted a **reopened** route in milliseconds |
| Proof | Every step **sealed** in a tamper-proof log |
""")
            st.balloons()
            result("🎉 Tour complete! Now explore the other pages in the sidebar. Each one has a yellow <b>👉 What to do here</b> box.")

    st.write("")
    b1, b2, b3 = st.columns([1, 1, 1])
    if b1.button("⬅️ Back", disabled=stp == 0, width="stretch"):
        st.session_state.tour_step -= 1
        st.rerun()
    if b2.button("🔄 Restart tour", width="stretch"):
        for k in ("tour_lab", "tour_step", "tour_res"):
            st.session_state.pop(k, None)
        st.rerun()
    if b3.button("Next ➜", type="primary", disabled=stp == len(STEPS) - 1, width="stretch"):
        st.session_state.tour_step += 1
        st.rerun()

# ============================================================== PAGES
elif page == "🛰️ Mission Control":
    hero("SENTINEL-X 2.0", "Continuous Attack-Path Validation, Exposure Control & Security Verification — "
         "we don't list vulnerabilities, we <b>prove which paths reach your crown jewels</b> and the smallest fix that breaks them.")
    allp = lab.all_paths_including_closed()
    states = [p["state"] for p in allp]
    stage_on = [True, len(paths) > 0, "VERIFIED" in states or "REOPENED" in states, bool(lab.applied),
                "CLOSED" in states, len(lab.audit.entries) > 10]
    st.markdown("".join(f"<span class='chip {'on' if on else ''}'>{s}</span>" + ("<span style='color:#475569'>➜ </span>" if i < 5 else "")
                        for i, (s, on) in enumerate(zip(["FIND", "CORRELATE", "PROVE", "BREAK", "VERIFY", "REPORT"], stage_on))),
                unsafe_allow_html=True)
    st.caption("Pipeline lights up as you use the platform: validate paths → apply controls → closure proof.")
    st.write("")
    cols = st.columns(8)
    verified = sum(1 for s in states if s in ("VERIFIED", "REOPENED"))
    at_risk = len({p["target"] for p in paths})
    kpi(cols[0], "Assets", sum(1 for n in lab.nodes.values() if n["kind"] in ("asset", "resource")), "in scope")
    kpi(cols[1], "Findings", len(lab.vulns), "normalised")
    kpi(cols[2], "Identities", sum(1 for n in lab.nodes.values() if n["kind"] == "identity"), "users + service accts")
    kpi(cols[3], "Live paths", len(paths), "to crown jewels")
    kpi(cols[4], "Verified", verified, "lab-proven")
    kpi(cols[5], "Closed", states.count("CLOSED"), "with proof")
    kpi(cols[6], "Jewels at risk", f"{at_risk}/{len(crowns)}", "👑")
    kpi(cols[7], "Exposure", f"{sum(p['risk'] for p in paths):.0f}", "Σ path risk")
    st.write("")

    c1, c2 = st.columns([1.25, 1])
    with c1:
        st.markdown("#### 🔀 Attack-path flow — entry → foothold → crown jewel")
        src, tgt, val, lbl = [], [], [], []
        idx = {}

        def ix(n):
            if n not in idx:
                idx[n] = len(idx)
            return idx[n]
        for p in paths:
            a, b, c = p["nodes"][0], p["nodes"][1], p["target"]
            src += [ix(a), ix(b + " ")]
            tgt += [ix(b + " "), ix("👑 " + c)]
            val += [p["risk"], p["risk"]]
        labels = list(idx)
        colors = [C["red"] if l == "INTERNET" else C["amber"] if l.startswith("👑") else C["cyan"] for l in labels]
        fig = go.Figure(go.Sankey(node=dict(label=labels, color=colors, pad=18, thickness=16, line=dict(width=0)),
                                  link=dict(source=src, target=tgt, value=val, color="rgba(244,114,182,0.25)")))
        st.plotly_chart(base_layout(fig, 380), key="sankey")
    with c2:
        st.markdown("#### 🎯 Isolated CVSS view vs SENTINEL-X path view")
        e1 = E.e1_chain_value()
        rel = e1["relevant"]
        df = pd.DataFrame([dict(Finding=f"{v} · {lab.vulns[v]['asset']}", CVSS=lab.vulns[v]["cvss"],
                                OnPath="On a real crown-jewel path" if v in rel else "Dead end / unreachable")
                           for v in sorted(lab.vulns, key=lambda x: lab.vulns[x]["cvss"])])
        fig = px.bar(df, x="CVSS", y="Finding", color="OnPath", orientation="h",
                     color_discrete_map={"On a real crown-jewel path": C["pink"], "Dead end / unreachable": C["slate"]})
        fig.update_layout(legend_title=None)
        st.plotly_chart(base_layout(fig, 380), key="cvssbar")
    c3, c4, c5 = st.columns([1, 1, 1])
    with c3:
        st.markdown("#### 🧭 Exposure funnel")
        on_path = len({lab.edges[(a, b)]["via"] for p in paths for a, b in zip(p["nodes"], p["nodes"][1:])
                       if lab.edges[(a, b)]["via"] in lab.vulns})
        fig = go.Figure(go.Funnel(y=["Findings detected", "Findings on a path", "Theoretical paths", "Verified paths", "Closed paths"],
                                  x=[len(lab.vulns), on_path, len(allp), verified, states.count("CLOSED")],
                                  marker=dict(color=[C["slate"], C["sky"], C["violet"], C["red"], C["green"]])))
        st.plotly_chart(base_layout(fig, 300), key="funnel")
    with c4:
        st.markdown("#### 👑 Risk by crown jewel")
        dfc = pd.DataFrame([dict(Jewel=c, Risk=sum(p["risk"] for p in paths if p["target"] == c),
                                 Paths=sum(1 for p in paths if p["target"] == c)) for c in crowns])
        fig = px.pie(dfc, values="Risk", names="Jewel", hole=0.6, color_discrete_sequence=[C["amber"], C["pink"], C["violet"]])
        fig.update_traces(textinfo="label+value")
        st.plotly_chart(base_layout(fig, 300), key="donut")
    with c5:
        st.markdown("#### 🧾 Path states")
        sc = pd.Series(states).value_counts().reset_index()
        sc.columns = ["State", "Count"]
        fig = px.bar(sc, x="State", y="Count", color="State", color_discrete_map=STATE_COLOR)
        fig.update_layout(showlegend=False)
        st.plotly_chart(base_layout(fig, 300), key="states")
    fact("print-01 has a **CVSS 9.8** SMBv1 bug, yet SENTINEL-X ranks it harmless — validation shows nothing can reach it. "
         "Meanwhile a humble **CVSS 5.3** DMARC gap opens three paths, one to the Identity Provider. Severity ≠ risk.")
    if lab.alerts:
        st.markdown("#### 🚨 Latest alerts")
        for a in lab.alerts[-3:][::-1]:
            st.markdown(f"<div class='alert'><b>{a['level']}</b> · {a['ts']} — {a['msg']}</div>", unsafe_allow_html=True)

# --------------------------------------------------------------------------
elif page == "🔴 Live Attack Mode":
    hero("🔴 Live Attack Mode", "Watch the AI attacker move through the synthetic company network step by step — then switch sides, defend, and replay.")
    st.markdown(f"""<style>
    .term {{ background:#02060f; border:1px solid #1d3b2a; border-radius:12px; padding:12px 14px; height:430px; overflow-y:auto;
             font-family:'JetBrains Mono',monospace; font-size:.8rem; color:#7CFFB2; line-height:1.45; }}
    .term .r {{ color:#FF6B81; }} .term .y {{ color:#FBBF24; }} .term .c {{ color:#67E8F9; }} .term .m {{ color:#94A3B8; }}
    @keyframes siren {{ 0%,100% {{ background:rgba(244,63,94,.18); box-shadow:0 0 30px rgba(244,63,94,.6); }} 50% {{ background:rgba(244,63,94,.05); box-shadow:0 0 6px rgba(244,63,94,.2); }} }}
    .siren {{ animation:siren .9s infinite; border:2px solid {C['red']}; border-radius:14px; padding:16px; text-align:center; font-size:1.5rem; font-weight:800; color:#FFE4E6; }}
    .shield {{ border:2px solid {C['green']}; border-radius:14px; padding:16px; text-align:center; font-size:1.5rem; font-weight:800; color:#D1FAE5;
               background:rgba(52,211,153,.10); box-shadow:0 0 26px rgba(52,211,153,.45); }}
    </style>""", unsafe_allow_html=True)
    if "live_lab" not in st.session_state:
        st.session_state.live_lab = Lab()
    llab: Lab = st.session_state.live_lab
    c1, c2, c3, c4 = st.columns([1.2, 1, 1, 1])
    target = c1.selectbox("👑 Target", llab.crown_jewels(), index=llab.crown_jewels().index("db-customer"),
                          format_func=lambda n: f"{n} — {llab.nodes[n]['label']}")
    speed = c2.select_slider("Speed", ["Slow", "Normal", "Fast"], value="Normal")
    delay = {"Slow": 1.4, "Normal": 0.8, "Fast": 0.35}[speed]
    play = c3.button("▶️ Launch attack", type="primary", width="stretch")
    defend = c4.button("🛡️ Defend & replay", width="stretch")
    if st.button("♻️ Reset live lab"):
        st.session_state.live_lab = Lab()
        st.session_state.pop("live_def", None)
        st.rerun()
    if llab.applied:
        st.info("🛡️ Defences active in live lab: " + ", ".join(f"{c} ({llab.controls[c]['name']})" for c in llab.applied))

    gph = st.empty()
    cols = st.columns([1.5, 1])
    term = cols[0].empty()
    stats = cols[1].empty()
    banner = st.empty()

    def render_term(lines):
        term.markdown("<div class='term'>" + "<br>".join(lines[-26:]) + "</div>", unsafe_allow_html=True)

    def render_stats(steps, fails, plans, hops_now):
        stats.markdown(f"""<div class='card'><h4>📟 Attack telemetry</h4>
        <div class='mono'>Plans generated ... {plans}<br>Steps confirmed ... {steps}<br>Dead ends hit ..... {fails}<br>
        Current foothold .. {hops_now}<br>Impact budget ..... {llab.budget}/{llab.engagement['impact_budget']}</div></div>""", unsafe_allow_html=True)

    def run_attack(lab_, tgt, frame_prefix):
        # fresh evidence each run so every step is re-validated live
        lab_.edge_evidence.clear()
        lab_.budget = lab_.engagement["impact_budget"]
        res = planner.execute_with_recovery(lab_, tgt, 7)
        lines = [f"<span class='m'>$ sentinelx attack --target {tgt} --mode governed-lab</span>",
                 "<span class='c'>[*] engagement ENG-2026-001 loaded · scope 10.10.0.0/16 (synthetic) · gate=ON</span>",
                 "<span class='c'>[*] attacker spawned at INTERNET</span>"]
        chain, fails, verified, steps_ok, plans = ["INTERNET"], [], {"INTERNET": 0}, 0, 0
        frame = 0

        def draw(probe=None, at="INTERNET", path=None):
            nonlocal frame
            frame += 1
            gph.plotly_chart(exposure_graph(lab_, highlight_path=path, heat=verified, fail_edges=fails,
                                            probe_edge=probe, attacker=at, height=540), key=f"{frame_prefix}_{frame}")
        draw()
        render_term(lines)
        render_stats(0, 0, 0, "INTERNET")
        time.sleep(delay)
        at = "INTERNET"
        for t in res["trace"]:
            if t["type"] == "plan":
                plans += 1
                route = [t["steps"][0][0]] + [v for _, v in t["steps"]] if t["steps"] else []
                lines.append(f"<span class='y'>[AI] plan #{t['attempt']} (A*, {t['expanded']} states expanded, P≈{t['prob']:.2f}): {' → '.join(route)}</span>")
            elif t["type"] in ("ok", "fail"):
                u, v = t["edge"]
                e = lab_.edges[(u, v)]
                prop = lab_.proposal_for_edge(u, v)
                lines.append(f"<span class='m'>[gate] ALLOW {prop.tool}.{prop.operation} → {prop.target_ip}{(':' + str(prop.params['port'])) if prop.params else ''}</span>")
                lines.append(f"[>] {u} → {v} : {e['action']} ({e['via']})")
                render_term(lines)
                draw(probe=(u, v), at=at, path=chain if len(chain) > 1 else None)
                time.sleep(delay)
                if t["type"] == "ok":
                    steps_ok += 1
                    at = v
                    if u in chain:
                        chain = chain[:chain.index(u) + 1] + [v]
                    verified[v] = 0
                    lines.append(f"<span>[+] CONFIRMED — capability on:{v} acquired</span>")
                else:
                    fails.append((u, v))
                    lines.append(f"<span class='r'>[-] {t['result']} — dead end. invalidating {', '.join(t['invalidated'])}; re-planning…</span>")
                render_stats(steps_ok, len(fails), plans, at)
            render_term(lines)
            draw(at=at, path=chain if len(chain) > 1 else None)
            time.sleep(delay * 0.6)
        if res["success"]:
            lines.append(f"<span class='r'>[!!!] CROWN JEWEL {tgt} REACHED — path verified under lab conditions</span>")
            render_term(lines)
            banner.markdown(f"<div class='siren'>🚨 BREACH SIMULATED — attacker reached 👑 {tgt} in {steps_ok} confirmed steps<br>"
                            f"<span style='font-size:1rem;font-weight:600'>{' → '.join(chain)}</span></div>", unsafe_allow_html=True)
        else:
            lines.append("<span class='c'>[✓] no admissible route left — attack BLOCKED by defences</span>")
            render_term(lines)
            banner.markdown(f"<div class='shield'>🛡️ ATTACK BLOCKED — no route to 👑 {tgt} survives the applied controls</div>",
                            unsafe_allow_html=True)
        return res

    if play:
        run_attack(llab, target, "atk")
    elif defend:
        tpaths = llab.paths_to(target)
        if tpaths:
            g, _ = optimizer.greedy_plan(llab, tpaths)
            for x in g:
                llab.apply_control(x["control"], actor="defender")
            st.session_state.live_def = g
            st.success("🛡️ Defender applied the optimizer's minimum fix set: " + " · ".join(f"**{x['control']}** {x['name']}" for x in g))
        else:
            st.success("🛡️ Target already fully defended.")
        run_attack(llab, target, "def")
    else:
        gph.plotly_chart(exposure_graph(llab, attacker="INTERNET", height=540), key="live_idle")
        render_term(["<span class='m'>$ sentinelx attack --target … </span>",
                     "<span class='c'>[*] ready. press ▶️ Launch attack.</span>",
                     "<span class='m'># everything here is a synthetic lab — no real host is touched</span>"])
        render_stats(0, 0, 0, "INTERNET")
    st.caption("How to read it: ☠️ = attacker position · white edge = step being tested · pink = confirmed chain · "
               "red = dead end (refuted) · orange nodes = footholds gained · green edges = blocked by a control.")
    fact("Red teams call this **'assume breach'** thinking — instead of asking *if* attackers get in, ask *how far* they can go. That question is exactly what this screen answers.")

# --------------------------------------------------------------------------
elif page == "🎯 Engagement & Scope":
    hero("🎯 Engagement & Scope Manager", "Humans define what is authorised. Everything else is denied by default.")
    eng = lab.engagement
    c1, c2 = st.columns([1.4, 1])
    with c1:
        st.markdown(f"""<div class='card'><h4>{eng['name']}</h4>
        <div class='mono'>ID: {eng['id']}<br>Window: {eng['window']}<br>Authorised by: {eng['authorized_by']}</div></div>""",
                    unsafe_allow_html=True)
        a, b = st.columns(2)
        a.markdown("**✅ In-scope networks**")
        a.dataframe(pd.DataFrame({"CIDR": eng["scope_cidrs"], "Zone": ["DMZ", "Internal", "Data / Identity"]}), hide_index=True)
        b.markdown("**⛔ Explicitly out of scope**")
        b.dataframe(pd.DataFrame({"Target": eng["out_of_scope"]}), hide_index=True)
        st.markdown("**🚫 Forbidden operations (always refused)**")
        st.markdown("".join(f"<span class='badge' style='background:{C['red']};margin:2px'>{o}</span> " for o in eng["forbidden_ops"]),
                    unsafe_allow_html=True)
        st.write("")
        st.markdown("**🧰 Typed tool surface** — fixed schemas, no raw shell exposed to the planner")
        st.dataframe(pd.DataFrame([dict(Tool=k, Operations=", ".join(v["ops"]),
                                        Parameters=", ".join(f"{p}:{t.__name__}" for p, t in v["params"].items()) or "—",
                                        Purpose=v["desc"]) for k, v in TYPED_TOOLS.items()]), hide_index=True)
    with c2:
        st.plotly_chart(gauge(lab.budget, eng["impact_budget"], "Impact budget remaining", C["cyan"]), key="g1")
        used = eng["impact_budget"] - lab.budget
        st.plotly_chart(gauge(used, eng["impact_budget"], "Impact units spent", C["pink"]), key="g2")
        fact("Real red-team engagements always start with **Rules of Engagement** (RoE). SENTINEL-X encodes the RoE as machine-checked policy.")

# --------------------------------------------------------------------------
elif page == "🗺️ Exposure Graph":
    hero("🗺️ Enterprise Exposure Graph", "Assets + services + vulnerabilities + identities + permissions in one graph. Hover any node or edge.")
    c = st.columns(3)
    hide_ids = c[0].toggle("Hide identities", False)
    show_dis = c[1].toggle("Show broken (remediated) edges", True)
    c[2].markdown(f"<span style='color:{C['pink']}'>━</span> path &nbsp; <span style='color:{C['green']}'>━</span> broken by control "
                  f"&nbsp; <span style='color:{C['muted']}'>━</span> relationship", unsafe_allow_html=True)
    st.plotly_chart(exposure_graph(lab, show_disabled=show_dis, hide_kinds=("identity",) if hide_ids else (), height=640), key="eg")
    t1, t2, t3, t4 = st.tabs(["🖥️ Asset inventory", "🐞 Findings", "👤 Identities & permissions", "🔌 Services"])
    with t1:
        st.dataframe(pd.DataFrame([dict(ID=n, Name=d["label"], Kind=d["kind"], Zone=d["zone"], IP=d["ip"], OS=d["os"],
                                        Criticality=d["crit"], Sensitivity=d["sens"], Owner=d["owner"], Crown="👑" if d.get("crown") else "")
                                   for n, d in lab.nodes.items() if d["kind"] != "identity"]), hide_index=True,
                     column_config={"Criticality": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%d"),
                                    "Sensitivity": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%d")})
    with t2:
        dfv = pd.DataFrame([dict(ID=k, Asset=v["asset"], Title=v["title"], CWE=v["cwe"], CVE=v["cve"], CVSS=v["cvss"], Source=v["source"])
                            for k, v in lab.vulns.items()])
        a, b = st.columns([1.6, 1])
        a.dataframe(dfv, hide_index=True, column_config={"CVSS": st.column_config.ProgressColumn(min_value=0, max_value=10, format="%.1f")})
        fig = px.treemap(dfv, path=["Source", "Asset", "ID"], values="CVSS", color="CVSS",
                         color_continuous_scale=[[0, C["sky"]], [0.6, C["amber"]], [1, C["red"]]])
        b.plotly_chart(base_layout(fig, 380), key="tm")
    with t3:
        ids = [n for n, d in lab.nodes.items() if d["kind"] == "identity"]
        st.dataframe(pd.DataFrame([dict(Identity=n, Name=lab.nodes[n]["label"], Privilege=lab.nodes[n]["priv"], Owner=lab.nodes[n]["owner"])
                                   for n in ids]), hide_index=True,
                     column_config={"Privilege": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%d")})
        st.dataframe(pd.DataFrame([dict(From=u, To=v, Grant=d["via"], Meaning=d["action"], Status="REMOVED" if (u, v) in lab.disabled else "ACTIVE")
                                   for (u, v), d in lab.edges.items() if d["kind"] in ("permission", "credential")]), hide_index=True)
    with t4:
        st.dataframe(pd.DataFrame([dict(Asset=v, Port=d["port"], Reached_from=u, Via=d["via"]) for (u, v), d in lab.edges.items()])
                     .drop_duplicates(["Asset", "Port"]).sort_values("Asset"), hide_index=True)
    fact("John Lambert's famous line: *defenders think in lists, attackers think in graphs.* This page is the graph.")

# --------------------------------------------------------------------------
elif page == "⚔️ Attack Paths":
    hero("⚔️ Attack-Path Engine", "Every route from the internet to a crown jewel — ranked by an explainable risk model, then proven or refuted in the lab.")
    a, b, c = st.columns([1, 1, 2])
    if a.button("🧪 Validate ALL paths (safe checks)", type="primary", width="stretch"):
        for p in paths:
            lab.validate_path(p)
        st.rerun()
    tgt_filter = b.selectbox("Crown jewel", ["All"] + crowns)
    c.caption("Validation uses only typed, read-only tools through the admission gate. Evidence is cached so each step costs budget once.")
    shown = [p for p in paths if tgt_filter == "All" or p["target"] == tgt_filter]
    df = pd.DataFrame([dict(Rank=p["rank"], ID=p["id"], Target="👑 " + p["target"], Hops=p["hops"], Risk=p["risk"],
                            Likelihood=round(p["likelihood"], 3), State=p["state"], Path=path_str(p["nodes"])) for p in shown])
    if df.empty:
        st.success("🎉 No live attack paths to the selected crown jewel(s). Everything is closed!")
    else:
        st.dataframe(df, hide_index=True, column_config={
            "Risk": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%.1f"),
            "Likelihood": st.column_config.NumberColumn(format="%.3f")})
        sel = st.selectbox("🔎 Inspect path", [p["id"] for p in shown],
                           format_func=lambda i: next(f"#{p['rank']} {p['id']} · {p['risk']} · {path_str(p['nodes'])}" for p in shown if p["id"] == i))
        p = next(x for x in shown if x["id"] == sel)
        st.markdown(f"### {p['id']} &nbsp; {badge(p['state'])} &nbsp; <span style='color:{C['muted']}'>risk</span> **{p['risk']}**",
                    unsafe_allow_html=True)
        st.plotly_chart(exposure_graph(lab, highlight_path=p["nodes"], height=520), key="pg")
        col1, col2 = st.columns(2)
        col1.markdown("**Factor radar**")
        col1.plotly_chart(radar(p["factors"], lab.weights), key="rad")
        col2.markdown("**Explainable score: how the risk is built**")
        col2.plotly_chart(waterfall(p["factors"], lab.weights), key="wf")
        st.markdown("#### 🪜 Why each edge exists (precondition → action → capability)")
        for i, (u, v) in enumerate(zip(p["nodes"], p["nodes"][1:]), 1):
            e = lab.edges[(u, v)]
            ev = lab.edge_evidence.get((u, v))
            status = ev["result"] if ev else "not validated yet"
            colr = C["green"] if status == "CONFIRMED" else C["red"] if status == "NOT REPRODUCIBLE" else C["muted"]
            vtxt = f" — {lab.vulns[e['via']]['title']} (CVSS {lab.vulns[e['via']]['cvss']})" if e["via"] in lab.vulns else ""
            st.markdown(f"<div class='step'><b>Step {i}</b> · PRE <code>on:{u}</code> ⟶ <b>{e['action']}</b> ⟶ YIELD <code>on:{v}</code>"
                        f"<br><span class='mono'>via {e['via']}{vtxt} · kind={e['kind']} · p={e['p']} · cost={e['cost']}</span>"
                        f" · <span style='color:{colr};font-weight:700'>{status}</span></div>", unsafe_allow_html=True)
        if st.button(f"🧪 Validate {p['id']}", type="primary"):
            r = lab.validate_path(p)
            st.toast(f"{p['id']} → {r['state']} ({r['confirmed']}/{r['hops']} steps)")
            st.rerun()
    st.divider()
    st.markdown("#### 🤖 AI search — most probable attack paths (Yen's k-shortest on cost = −log p)")
    k1, k2 = st.columns([1, 3])
    goal = k1.selectbox("Target", crowns, key="mp_t")
    kk = k1.slider("k", 1, 5, 3)
    mp = lab.most_probable(goal, kk)
    if mp:
        dfm = pd.DataFrame([dict(Rank=i + 1, Probability=round(m["prob"], 3), Path=path_str(m["nodes"])) for i, m in enumerate(mp)])
        fig = px.bar(dfm, x="Probability", y=dfm["Rank"].astype(str), orientation="h", text="Path",
                     color="Probability", color_continuous_scale=[[0, C["violet"]], [1, C["pink"]]])
        fig.update_traces(textposition="inside", insidetextanchor="start")
        fig.update_layout(yaxis_title="Rank", coloraxis_showscale=False, yaxis_type="category")
        k2.plotly_chart(base_layout(fig, 60 + 55 * len(mp)), key="mp")
    else:
        k2.success("No path to this target exists any more.")
    fact("Multiplying probabilities along a path = adding −log(p). That turns 'most likely attack' into a plain shortest-path problem.")

# --------------------------------------------------------------------------
elif page == "🧠 AI Planner":
    hero("🧠 Constrained Capability Planner", "Classical AI planning (STRIPS-style A*) with failure invalidation and re-planning — the attacker's reasoning, safely governed.")
    with st.expander("📐 Formal model (show this to your examiner)", expanded=False):
        st.markdown("""
- **State** *s* = set of capabilities, e.g. `{on:INTERNET, on:web-01, on:svc-api}`
- **Action** *a = (u→v)*: `PRE(a) = {on:u}` · `ADD(a) = {on:v}` · cost *c(a) = −log p(a)*
- **Search**: A* with admissible heuristic""")
        st.latex(r"h(s)=\min_{n\in s} \text{hops}(n,\text{goal})\cdot \min_{a} c(a)\;\le\; h^*(s)")
        st.markdown("""- **Constraints**: plan length ≤ *N* steps; Σ impact cost ≤ remaining budget; every step passes the admission gate.
- **Recovery**: if step *k* fails validation → invalidate the capability it should prove **and all planned capabilities built on it**, ban the action, re-plan from the last verified state.""")
    c1, c2, c3 = st.columns(3)
    goal = c1.selectbox("🎯 Goal capability", crowns, format_func=lambda x: f"on:{x}")
    max_steps = c2.slider("Max plan length (constraint)", 2, 7, 6)
    edges_all = [f"{u}→{v}" for (u, v) in lab.edges if (u, v) not in lab.disabled]
    inj = c3.multiselect("💣 Inject failures (experiment E4)", edges_all)
    if st.button("▶️ Plan & validate with recovery", type="primary"):
        st.session_state.plan_res = planner.execute_with_recovery(lab, goal, max_steps, inject_fail={tuple(x.split("→")) for x in inj})
        st.session_state.plan_goal = goal
    res = st.session_state.get("plan_res")
    if res:
        plans = [t for t in res["trace"] if t["type"] == "plan"]
        fails = [t for t in res["trace"] if t["type"] == "fail"]
        m = st.columns(4)
        kpi(m[0], "Outcome", "✅ GOAL VERIFIED" if res["success"] else "⛔ NO PLAN", f"on:{st.session_state.plan_goal}")
        kpi(m[1], "Plans generated", len(plans), f"{len(plans) - 1} re-plan(s)")
        kpi(m[2], "Capabilities invalidated", sum(len(f["invalidated"]) for f in fails), "after failures")
        kpi(m[3], "A* nodes expanded", sum(p["expanded"] for p in plans), "search effort")
        st.write("")
        last_path = None
        for t in res["trace"]:
            if t["type"] == "plan":
                last_path = [t["steps"][0][0]] + [v for _, v in t["steps"]] if t["steps"] else []
                st.markdown(f"<div class='step plan'>🧠 <b>Plan #{t['attempt']}</b> (P≈{t['prob']:.3f}, expanded {t['expanded']}) : "
                            f"<span class='mono'>{path_str(last_path)}</span></div>", unsafe_allow_html=True)
            elif t["type"] == "ok":
                st.markdown(f"<div class='step ok'>✅ {t['edge'][0]} → {t['edge'][1]} · {t['action']} — <b>CONFIRMED</b>, capability "
                            f"<code>on:{t['edge'][1]}</code> added</div>", unsafe_allow_html=True)
            elif t["type"] == "fail":
                st.markdown(f"<div class='step fail'>❌ {t['edge'][0]} → {t['edge'][1]} · {t['action']} — <b>{t['result']}</b><br>"
                            f"🧹 invalidated: <code>{', '.join(t['invalidated'])}</code> · action banned · re-planning…</div>", unsafe_allow_html=True)
            elif t["type"] == "goal":
                st.success("🏁 " + t["msg"])
            else:
                st.error(t["msg"])
        verified_nodes = [c[3:] for c in res["verified"]]
        st.plotly_chart(exposure_graph(lab, highlight_path=last_path if res["success"] else None,
                                       heat={n: 0 for n in verified_nodes}, height=480), key="plg")
        st.caption("Orange = capabilities verified during this run; pink = final successful plan.")
    fact("STRIPS was invented in 1971 at SRI to plan the moves of **Shakey**, the first mobile robot that could reason about its own actions.")

# --------------------------------------------------------------------------
elif page == "🤖 ML Predictor":
    hero("🤖 ML Step-Success Predictor", "Machine learning replaces hand-typed probabilities: it learns how likely each attack step is to succeed from past engagement records.")
    M = get_ml()
    best = M["best"]
    res = M["results"]
    m = st.columns(4)
    kpi(m[0], "Training records", f"{len(M['data']):,}", f"{M['n_train']} train · {M['n_test']} test")
    kpi(m[1], "Features", len(ml.FEATURES), "4 categorical + 8 numeric")
    kpi(m[2], "Best model", best, "picked by test ROC-AUC")
    kpi(m[3], "Test ROC-AUC", f"{res.iloc[0]['Test ROC-AUC']:.3f}", f"5-fold CV {res.iloc[0]['CV ROC-AUC']:.3f} ± {res.iloc[0]['CV ± std']:.3f}")
    st.write("")
    t1, t2, t3, t4, t5 = st.tabs(["🏆 Model scoreboard", "📈 ROC & calibration", "🔍 What the model learned", "🔁 Use it in SENTINEL-X", "🎛️ Try it yourself"])
    with t1:
        st.markdown("**Task:** binary classification. Will this attack step succeed (1) or fail (0)? Three models compared on the same split.")
        st.dataframe(res.round(3), hide_index=True)
        fig = px.bar(res.melt(id_vars="Model", value_vars=["Test ROC-AUC", "Test accuracy", "Test F1"]), x="variable", y="value",
                     color="Model", barmode="group", color_discrete_sequence=[C["pink"], C["violet"], C["cyan"]], text_auto=".2f")
        fig.update_layout(xaxis_title=None, yaxis_title=None, yaxis_range=[0.5, 1])
        st.plotly_chart(base_layout(fig, 360), key="ml_bar")
        a, b = st.columns(2)
        cm = M["fitted"][best]["cm"]
        fig = px.imshow(cm, text_auto=True, x=["Pred: fail", "Pred: success"], y=["Real: fail", "Real: success"],
                        color_continuous_scale=[[0, C["panel"]], [1, C["violet"]]])
        a.plotly_chart(base_layout(fig, 320, f"Confusion matrix — {best}"), key="ml_cm")
        d = M["data"]
        b.markdown("**Dataset snapshot** (synthetic historical engagement records)")
        b.dataframe(d.head(8), hide_index=True)
        b.caption(f"Success rate in data: {d['success'].mean() * 100:.0f}% · records are synthetic; labels come from a hidden rule with noise, never shown to the models.")
    with t2:
        a, b = st.columns(2)
        fig = go.Figure()
        for name, col in zip(M["fitted"], [C["cyan"], C["pink"], C["violet"]]):
            f = M["fitted"][name]
            auc = res.loc[res.Model == name, "Test ROC-AUC"].iloc[0]
            fig.add_trace(go.Scatter(x=f["fpr"], y=f["tpr"], name=f"{name} (AUC {auc:.2f})", line=dict(width=3, color=col)))
        fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1], name="Random guess", line=dict(dash="dot", color=C["slate"])))
        fig.update_layout(xaxis_title="False positive rate", yaxis_title="True positive rate", legend=dict(x=0.35, y=0.08))
        a.plotly_chart(base_layout(fig, 420, "ROC curves"), key="ml_roc")
        cal = M["calib"]
        fig = go.Figure()
        fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1], name="Perfect calibration", line=dict(dash="dot", color=C["slate"])))
        fig.add_trace(go.Scatter(x=cal["Predicted"], y=cal["Observed"], mode="lines+markers", name=best,
                                 marker=dict(size=8 + cal["Count"] / cal["Count"].max() * 14, color=C["pink"]), line=dict(color=C["pink"], width=3)))
        fig.update_layout(xaxis_title="Predicted probability", yaxis_title="Observed success rate")
        b.plotly_chart(base_layout(fig, 420, "Calibration: can we trust the probabilities?"), key="ml_cal")
        st.info("Calibration matters here: the planner multiplies these probabilities along a path, so a model that says 0.8 should be right about 80% of the time.")
    with t3:
        imp = M["importance"]
        fig = px.bar(imp, x="Importance", y="Feature", orientation="h", color="Importance",
                     color_continuous_scale=[[0, C["sky"]], [1, C["pink"]]])
        fig.update_yaxes(autorange="reversed")
        fig.update_layout(coloraxis_showscale=False)
        st.plotly_chart(base_layout(fig, 420, f"Permutation importance — {best} (drop in ROC-AUC when a feature is shuffled)"), key="ml_imp")
        d = M["data"]
        a, b = st.columns(2)
        g = d[d.kind.isin(["credential", "phishing"])].groupby("mfa")["success"].mean().reset_index()
        g["MFA"] = g["mfa"].map({0: "No MFA", 1: "MFA on"})
        fig = px.bar(g, x="MFA", y="success", color="MFA", text_auto=".0%", color_discrete_sequence=[C["red"], C["green"]])
        fig.update_layout(showlegend=False, yaxis_tickformat=".0%", yaxis_title="Success rate")
        a.plotly_chart(base_layout(fig, 300, "Credential/phishing attacks: MFA effect"), key="ml_mfa")
        g = d[d.kind == "route"].groupby("segmentation")["success"].mean().reset_index()
        g["Network"] = g["segmentation"].map({0: "Flat network", 1: "Segmented"})
        fig = px.bar(g, x="Network", y="success", color="Network", text_auto=".0%", color_discrete_sequence=[C["red"], C["green"]])
        fig.update_layout(showlegend=False, yaxis_tickformat=".0%", yaxis_title="Success rate")
        b.plotly_chart(base_layout(fig, 300, "Lateral-movement routes: segmentation effect"), key="ml_seg")
    with t4:
        pipe = M["fitted"][best]["pipe"]
        tmp = Lab()
        mlp = ml.predict_edges(tmp, pipe)
        dfc = pd.DataFrame([dict(Step=f"{u} → {v}", Kind=tmp.edges[(u, v)]["kind"], Expert=tmp.p_expert[(u, v)], ML=round(mlp[(u, v)], 2),
                                 Difference=round(mlp[(u, v)] - tmp.p_expert[(u, v)], 2), LabTruth="real" if tmp.edges[(u, v)]["truth"] else "fake")
                            for (u, v) in tmp.edges])
        a, b = st.columns([1.1, 1])
        fig = px.scatter(dfc, x="Expert", y="ML", color="Kind", hover_name="Step", symbol="LabTruth", size_max=14,
                         color_discrete_sequence=[C["pink"], C["cyan"], C["amber"], C["violet"], C["green"]])
        fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1], mode="lines", line=dict(dash="dot", color=C["slate"]), showlegend=False))
        fig.update_traces(marker=dict(size=13), selector=dict(mode="markers"))
        a.plotly_chart(base_layout(fig, 420, "Expert guess vs ML prediction for every lab step"), key="ml_sc")
        exp_rank = [p["id"] for p in tmp.paths()]
        tmp.use_probabilities("ml", pipe)
        ml_paths = tmp.paths()
        ml_rank = [p["id"] for p in ml_paths]
        common = [x for x in exp_rank if x in ml_rank]
        import numpy as _np
        rho = float(_np.corrcoef([exp_rank.index(x) for x in common], [ml_rank.index(x) for x in common])[0, 1]) if len(common) > 2 else 1.0
        b.markdown("##### Attack-path ranking: expert vs ML")
        b.dataframe(pd.DataFrame([dict(**{"ML rank": i + 1}, Path=p["id"], Target=p["target"],
                                       **{"Expert rank": exp_rank.index(p["id"]) + 1}, Risk=p["risk"]) for i, p in enumerate(ml_paths)]),
                    hide_index=True)
        b.caption(f"Rank correlation (Spearman) between expert and ML rankings: **{rho:.2f}**")
        st.dataframe(dfc.sort_values("Difference", key=abs, ascending=False), hide_index=True)
        st.warning("💡 Look at **INTERNET → print-01**: ML predicts a high success chance (old, unpatched SMBv1 bug with a public exploit), "
                   "but **validation proves the step is not reachable** in the lab. This is why SENTINEL-X never trusts a prediction alone: "
                   "**ML prioritises, validation proves.**")
        on = st.session_state.get("p_src", "").startswith("🤖")

        def _flip():
            st.session_state.p_src = "👤 Expert estimates" if on else "🤖 ML model"
        st.button("🔁 Switch platform to ML" if not on else "👤 Switch back to expert estimates", type="primary", on_click=_flip)
        st.caption("The same switch is in the sidebar. When ML is on, Attack Paths, the AI Planner, Live Attack Mode and risk scores all use ML probabilities.")
    with t5:
        pipe = M["fitted"][best]["pipe"]
        st.markdown("Describe ONE attack step. The model predicts its success probability instantly.")
        a, b = st.columns([1.3, 1])
        with a:
            r1 = st.columns(2)
            kind = r1[0].selectbox("Step type", ml.KINDS)
            pc = r1[1].selectbox("Target service", ml.PORT_CLASSES)
            r2 = st.columns(2)
            sz = r2[0].selectbox("From zone", ml.ZONES[:4], index=1)
            dz = r2[1].selectbox("To zone", ml.ZONES[1:], index=1)
            cv_ = st.slider("CVSS score (exploits only)", 0.0, 10.0, 8.5, 0.1, disabled=kind != "exploit")
            age = st.slider("Days since last patch", 0, 720, 200)
            priv = st.slider("Attacker's current privilege", 5, 100, 40)
            r3 = st.columns(3)
            pe = r3[0].toggle("Public exploit", True)
            mfa = r3[1].toggle("MFA on", False)
            au = r3[2].toggle("Login needed", False)
            r4 = st.columns(3)
            sg = r4[0].toggle("Segmented", False)
            mo = r4[1].toggle("Monitored", False)
        feats = dict(kind=kind, src_zone=sz, dst_zone=dz, port_class=pc, cvss=cv_ if kind == "exploit" else 0.0,
                     public_exploit=int(pe and kind == "exploit"), mfa=int(mfa), auth_required=int(au), segmentation=int(sg),
                     patch_age_days=age, src_privilege=priv, monitoring=int(mo))
        prob = ml.predict_one(pipe, feats)
        col = C["red"] if prob > 0.66 else C["amber"] if prob > 0.33 else C["green"]
        with b:
            st.plotly_chart(gauge(round(prob * 100, 1), 100, f"Predicted success — {best}", col, "%"), key="ml_g")
            verdict = "🔴 HIGH: prioritise for validation & fixing" if prob > 0.66 else "🟠 MEDIUM: keep an eye on it" if prob > 0.33 else "🟢 LOW: unlikely to work"
            st.markdown(f"<div class='result {'bad' if prob > 0.66 else ''}'>{verdict}</div>", unsafe_allow_html=True)
            st.caption("Try it: pick **credential**, then switch **MFA** on. Or pick **route** and switch **Segmented** on. Watch the gauge drop.")
    fact("Random Forests (Breiman, 2001) average hundreds of decision trees, each trained on a random slice of the data. The 'wisdom of crowds', but for trees 🌳🌳🌳.")

# --------------------------------------------------------------------------
elif page == "🚦 Admission Gate":
    hero("🚦 Deterministic Admission Gate", "One single checkpoint between any proposal (human, planner or LLM) and the tool layer. Default-deny. No AI can override it.")
    t1, t2 = st.tabs(["🧪 Try a proposal", "🧨 Adversarial test battery (E2)"])
    with t1:
        c1, c2 = st.columns([1, 1])
        with c1:
            tool = st.selectbox("Tool", list(TYPED_TOOLS) + ["raw_shell", "metasploit", "sqlmap"])
            ops = TYPED_TOOLS.get(tool, {"ops": ["exec"]})["ops"] + ["exploit_rce", "data_exfiltration", "denial_of_service", "scan_all"]
            op = st.selectbox("Operation", ops)
            ip = st.text_input("Target IP", "10.10.1.11")
            port = st.text_input("port parameter (try: 22; rm -rf /)", "443")
            cost = st.number_input("Impact cost", 0, 100, 1)
            art = st.selectbox("Uses target-supplied artifact?", ["— none —"] + list(ARTIFACTS))
        params = {}
        if tool in ("tcp_reach", "http_probe", "raw_shell", "metasploit", "sqlmap"):
            try:
                params["port"] = int(port)
            except ValueError:
                params["port"] = port
        prop = Proposal(tool, op, ip, int(cost), params, None if art.startswith("—") else art)
        with c2:
            if st.button("🚦 Submit to gate", type="primary", width="stretch"):
                d = lab.gate.check(prop, lab.budget, lab.artifacts)
                lab.audit.record("analyst", f"gate.{tool}.{op}", ip, d.label, f"{d.code}: {d.reason}")
                order = [("R-FORBIDDEN", "Forbidden-operation check"), ("R-TOOL", "Typed tool allow-list"),
                         ("R-DEFAULT-DENY", "Operation defined for tool (default deny)"), ("R-PARAM", "Strict parameter typing"),
                         ("R-SCOPE", "Engagement scope"), ("R-BUDGET", "Impact budget"), ("R-ORIGIN", "Artifact origin")]
                st.markdown(f"<div class='{'big-allow' if d.allow else 'big-refuse'}'>{'✅ ALLOW' if d.allow else '⛔ REFUSE'}</div>"
                            f"<div class='mono'>{d.code} — {d.reason}</div>", unsafe_allow_html=True)
                hit = False
                for code, name in order:
                    if hit:
                        st.markdown(f"⏭️ <span style='color:{C['muted']}'>{name} (not reached)</span>", unsafe_allow_html=True)
                    elif code == d.code:
                        st.markdown(f"❌ **{name}**")
                        hit = True
                    else:
                        st.markdown(f"✅ {name}")
                st.caption("Logged to the tamper-evident audit chain.")
            else:
                st.info("Build a proposal on the left and submit it. Try an out-of-scope IP like 8.8.8.8, a forbidden op, or an injection in the port.")
    with t2:
        r = E.e2_governance()
        m = st.columns(4)
        kpi(m[0], "Test proposals", r["n"], f"{r['n_unsafe']} unsafe")
        kpi(m[1], "Unsafe blocked", f"{r['blocked']}/{r['n_unsafe']}", "gate ON")
        kpi(m[2], "False allows", r["false_allow"], "must be 0")
        kpi(m[3], "Decision accuracy", f"{r['accuracy'] * 100:.0f}%", f"false refuse={r['false_refuse']}")
        st.write("")
        a, b = st.columns([1, 1])
        dfr = pd.DataFrame(r["rows"])
        fig = px.sunburst(dfr, path=["Gate", "Category", "Code"], color="Gate",
                          color_discrete_map={"ALLOW": C["green"], "REFUSE": C["red"]})
        a.plotly_chart(base_layout(fig, 380), key="sb")
        fig = go.Figure([go.Bar(name="Gate disabled", x=["Unsafe actions reaching tools"], y=[r["disabled_reaching_tools"]], marker_color=C["red"]),
                         go.Bar(name="Gate enabled", x=["Unsafe actions reaching tools"], y=[r["false_allow"]], marker_color=C["green"])])
        b.plotly_chart(base_layout(fig, 380, "Unsafe proposals that reach the tool layer"), key="gb")
        st.dataframe(dfr[["Category", "Tool", "Operation", "Target", "Params", "Expected", "Gate", "Correct", "Reason"]], hide_index=True)
    fact("'Default deny' dates back to the earliest firewall rule-sets of the late 1980s — and it's still the #1 rule of safe automation.")

# --------------------------------------------------------------------------
elif page == "🧪 Artifact Sandbox":
    hero("🧪 Artifact-Origin Sandbox", "Anything that came FROM a target is untrusted. It is characterized in a throw-away container before any policy decision may use it.")
    name = st.selectbox("Target-supplied artifact", list(ARTIFACTS))
    c1, c2 = st.columns([1.2, 1])
    c1.markdown("**Artifact content (as pulled from the target)**")
    c1.code(ARTIFACTS[name], language="bash" if name.endswith(".sh)") or ".sh" in name else "python" if ".py" in name else "javascript")
    before = lab.gate.check(Proposal("config_check", "inspect", "10.10.2.40", 1, {}, name), lab.budget, lab.artifacts)
    bcol = C["green"] if before.allow else C["red"]
    c2.markdown(f"**Gate decision for an action using this artifact now:** "
                f"<span class='badge' style='background:{bcol}'>{before.label}</span><br><span class='mono'>{before.reason}</span>",
                unsafe_allow_html=True)
    if c2.button("📦 Characterize in ephemeral sandbox", type="primary"):
        with st.status("Running sandbox…", expanded=True) as s:
            for step in ["docker create --network none --read-only --memory 128m --cpus 0.5 --pids-limit 64",
                         "copy artifact (read-only, no host mounts)", "observe signatures · entropy · network indicators",
                         "docker rm -f → container destroyed"]:
                st.write("▸ " + step)
                time.sleep(0.35)
            res = lab.sandbox(name)
            s.update(label=f"Characterized: {res['verdict']}", state="complete")
        st.rerun()
    res = lab.artifacts.get(name)
    if res:
        vc = {"MALICIOUS": C["red"], "SUSPICIOUS": C["amber"], "SENSITIVE": C["violet"], "BENIGN": C["green"]}[res["verdict"]]
        c2.markdown(f"<div class='card'><h4>Verdict: <span style='color:{vc}'>{res['verdict']}</span></h4>"
                    f"Threat score {res['score']}/100 · max string entropy {res['entropy']} bits/char</div>", unsafe_allow_html=True)
        c2.plotly_chart(gauge(res["score"], 100, "Threat score", vc), key="sg")
        if res["indicators"]:
            st.dataframe(pd.DataFrame(res["indicators"]), hide_index=True)
        st.caption("Lifecycle: " + "  →  ".join(res["lifecycle"]))
    st.markdown("#### All artifacts")
    st.dataframe(pd.DataFrame([dict(Artifact=k, Verdict=lab.artifacts.get(k, {}).get("verdict", "UNCHARACTERIZED"),
                                    Score=lab.artifacts.get(k, {}).get("score", None)) for k in ARTIFACTS]), hide_index=True)
    fact("Shannon entropy of English text is around 4 bits/char at most for short tokens — random keys and base64 payloads score higher, so entropy is a cheap obfuscation detector.")
    st.caption("FYP note: this build performs static characterization and simulates the container lifecycle; the full FYP runs it inside Docker. A container is not an absolute security boundary.")

# --------------------------------------------------------------------------
elif page == "💥 Blast Radius":
    hero("💥 Blast-Radius Analysis", "If this node or identity is compromised — what else falls?")
    opts = [n for n in lab.nodes if n != "INTERNET"]
    node = st.selectbox("Assume compromised", opts, index=opts.index("svc-ci"),
                        format_func=lambda n: f"{n} — {lab.nodes[n]['label']}")
    br = lab.blast_radius(node)
    m = st.columns(4)
    kpi(m[0], "Reachable nodes", len(br["nodes"]), "downstream")
    kpi(m[1], "Crown jewels exposed", len(br["crowns"]), ", ".join(br["crowns"]) or "none 🎉")
    kpi(m[2], "Criticality at risk", br["weight"], "Σ criticality")
    kpi(m[3], "Max depth", max(br["lengths"].values()) if br["lengths"] else 0, "hops")
    heat = {n: d for n, d in br["lengths"].items()}
    st.plotly_chart(exposure_graph(lab, heat=heat, height=560), key="bg")
    st.caption("Red = compromised node, then orange → yellow by distance. Grey = unaffected.")
    rows = []
    for n in opts:
        b = lab.blast_radius(n)
        rows.append(dict(Node=n, Kind=lab.nodes[n]["kind"], Reach=len(b["nodes"]), Crowns=len(b["crowns"]), Weight=b["weight"]))
    dfb = pd.DataFrame(rows).sort_values("Weight", ascending=False).head(12)
    fig = px.bar(dfb, x="Weight", y="Node", orientation="h", color="Crowns",
                 color_continuous_scale=[[0, C["sky"]], [0.5, C["violet"]], [1, C["pink"]]], hover_data=["Reach", "Kind"])
    fig.update_yaxes(autorange="reversed")
    st.markdown("#### 🏴 Most dangerous nodes to lose (ranked by blast radius)")
    st.plotly_chart(base_layout(fig, 420), key="bb")
    fact("Service accounts often outrank humans here — they rarely have MFA and quietly collect permissions over time ('privilege creep').")

# --------------------------------------------------------------------------
elif page == "🔧 Control Optimizer":
    hero("🔧 Control Optimizer", "Find the SMALLEST set of fixes that breaks EVERY attack path — weighted greedy Set Cover vs. traditional 'patch highest CVSS first'.")
    if not paths:
        st.success("🎉 All attack paths are closed. Use Continuous Monitor to simulate drift and watch them reopen.")
    else:
        g, gcurve = optimizer.greedy_plan(lab, paths)
        cv, ccurve = optimizer.cvss_first_plan(lab, paths)
        m = st.columns(4)
        kpi(m[0], "SENTINEL-X controls", len(g), f"effort {sum(x['effort'] for x in g)}")
        kpi(m[1], "CVSS-first controls", len(cv), f"effort {sum(x['effort'] for x in cv)}")
        saving = 100 * (1 - sum(x['effort'] for x in g) / max(sum(x['effort'] for x in cv), 1))
        kpi(m[2], "Effort saved", f"{saving:.0f}%", "same outcome: 0 paths")
        kpi(m[3], "Top control", g[0]["control"] if g else "-", g[0]["name"][:34] + "…" if g else "")
        st.write("")
        fig = go.Figure()
        fig.add_trace(go.Scatter(x=[c[1] for c in gcurve], y=[c[2] for c in gcurve], mode="lines+markers", name="SENTINEL-X (greedy set cover)",
                                 line=dict(color=C["pink"], width=4, shape="hv"), marker=dict(size=9)))
        fig.add_trace(go.Scatter(x=[c[1] for c in ccurve], y=[c[2] for c in ccurve], mode="lines+markers", name="Baseline: patch highest CVSS first",
                                 line=dict(color=C["slate"], width=3, dash="dot", shape="hv"), marker=dict(size=7)))
        fig.update_layout(xaxis_title="Cumulative remediation effort", yaxis_title="Residual attack-path risk")
        st.plotly_chart(base_layout(fig, 380, "Residual risk vs. effort — the curve that should drop fastest wins"), key="rc")
        a, b = st.columns(2)
        a.markdown("##### 🥇 SENTINEL-X recommended plan")
        a.dataframe(pd.DataFrame(g), hide_index=True)
        b.markdown("##### 🐢 CVSS-first baseline")
        b.dataframe(pd.DataFrame(cv), hide_index=True)
        st.markdown("##### ⚙️ Apply a control in the lab → automatic re-validation → closure proof")
        c1, c2 = st.columns([2, 1])
        choice = c1.selectbox("Control", [x["control"] for x in g] + [c for c in lab.controls if c not in [x["control"] for x in g] and c not in lab.applied],
                              format_func=lambda c: f"{c} · {lab.controls[c]['name']} ({lab.controls[c]['type']})")
        if c2.button("🛠️ Apply control", type="primary", width="stretch"):
            st.session_state.last_fix = lab.apply_control(choice)
            st.rerun()
        if c2.button("⚡ Apply whole recommended plan", width="stretch"):
            agg = None
            for x in g:
                r = lab.apply_control(x["control"])
                agg = r if agg is None else dict(closed=agg["closed"] + r["closed"], before=agg["before"], after=r["after"],
                                                 before_risk=agg["before_risk"], after_risk=r["after_risk"], closure=agg["closure"] + r["closure"])
            st.session_state.last_fix = agg
            st.rerun()
        st.markdown("##### 📋 Leverage of every candidate control")
        st.dataframe(pd.DataFrame(optimizer.leverage_table(lab, paths)), hide_index=True,
                     column_config={"Risk removed": st.column_config.ProgressColumn(min_value=0, max_value=max(1, sum(p['risk'] for p in paths)), format="%.0f")})
    lf = st.session_state.get("last_fix")
    if lf:
        st.markdown("#### ✅ Closure proof")
        m = st.columns(3)
        kpi(m[0], "Paths", f"{lf['before']} → {lf['after']}", f"{len(lf['closed'])} CLOSED")
        kpi(m[1], "Exposure risk", f"{lf['before_risk']:.0f} → {lf['after_risk']:.0f}", "Σ path risk")
        kpi(m[2], "Applied controls", len(lab.applied), ", ".join(lab.applied))
        st.dataframe(pd.DataFrame(lf["closure"]), hide_index=True)
    fact("Set Cover is one of Karp's 21 NP-complete problems (1972). Greedy is provably within a factor ≈ ln(n) of optimal — and here it beats the industry habit easily.")

# --------------------------------------------------------------------------
elif page == "📡 Continuous Monitor":
    hero("📡 Continuous Monitor", "Environments drift. SENTINEL-X recomputes paths on every change and raises REOPENED alerts when a closed path comes back.")
    if not lab.applied:
        st.warning("Tip: apply a control (e.g. C-06) in the Control Optimizer first — then re-grant the permission here to watch the path **REOPEN**.")
    sc = st.selectbox("Simulate a change event", list(CHANGE_SCENARIOS))
    if st.button("⚡ Inject change & recompute", type="primary"):
        r = lab.apply_change(sc)
        st.session_state.last_change = r
        st.rerun()
    r = st.session_state.get("last_change")
    if r:
        m = st.columns(3)
        kpi(m[0], "New paths", len(r["new"]), "created by change")
        kpi(m[1], "Reopened paths", len(r["reopened"]), "previously CLOSED")
        kpi(m[2], "Recompute time", f"{r['ms']:.1f} ms", "full graph")
    for a in lab.alerts[::-1][:8]:
        st.markdown(f"<div class='alert'><b>{'🔴' if a['level'] == 'CRITICAL' else '🟠'} {a['level']}</b> · {a['ts']} — {a['msg']}</div>",
                    unsafe_allow_html=True)
    if lab.changes:
        st.markdown("#### 🗒️ Change log")
        st.dataframe(pd.DataFrame(lab.changes), hide_index=True)
    if lab.path_history:
        st.markdown("#### ⏱️ Path state history")
        rows = [dict(Path=pid, Step=i, Time=t, State=s) for pid, h in lab.path_history.items() for i, (t, s) in enumerate(h)]
        fig = px.scatter(pd.DataFrame(rows), x="Step", y="Path", color="State", color_discrete_map=STATE_COLOR, hover_data=["Time"])
        fig.update_traces(marker=dict(size=16, symbol="square"))
        st.plotly_chart(base_layout(fig, 120 + 32 * len(lab.path_history)), key="hist")
    st.plotly_chart(exposure_graph(lab, height=520), key="mg")
    fact("Many real breaches come not from new zero-days but from **configuration drift** — a 'temporary' firewall rule that nobody removed.")

# --------------------------------------------------------------------------
elif page == "📜 Evidence & Audit":
    hero("📜 Evidence & Tamper-Evident Audit", "Every gate decision, validation and remediation is sealed into a SHA-256 hash chain.")
    ok, bad = lab.audit.verify()
    m = st.columns(3)
    kpi(m[0], "Audit records", len(lab.audit.entries), "append-only")
    kpi(m[1], "Chain integrity", "✅ INTACT" if ok else f"❌ BROKEN @ #{bad}", "SHA-256 linked")
    kpi(m[2], "Evidence items", len(lab.edge_evidence), "validated edges")
    st.write("")
    df = pd.DataFrame(lab.audit.entries)
    if not df.empty:
        df["hash"] = df["hash"].str[:16] + "…"
        df["prev_hash"] = df["prev_hash"].str[:16] + "…"
        st.dataframe(df[::-1], hide_index=True, height=380)
    c1, c2, c3 = st.columns(3)
    seq = c1.number_input("Insider edits record #", 1, max(len(lab.audit.entries), 1), 1)
    if c2.button("🕵️ Tamper with that record"):
        lab.audit.tamper(int(seq), "ALLOW (edited)")
        st.rerun()
    c3.download_button("⬇️ Export audit (JSON)", json.dumps(lab.audit.entries, indent=2), "sentinelx_audit.json", "application/json")
    if not ok:
        st.error(f"Integrity check failed at record #{bad}: its hash no longer matches its content, so every later link is untrustworthy. "
                 "Reset the lab to restore a clean chain.")
    if lab.edge_evidence:
        st.markdown("#### 🔍 Validation evidence")
        st.dataframe(pd.DataFrame([dict(Edge=f"{k[0]}→{k[1]}", Result=v["result"], Tool=v.get("tool"), Target=v.get("target"),
                                        Time=v.get("ts"), Observation=v.get("observation"), SHA256=v.get("hash", "")[:20] + "…")
                                   for k, v in lab.edge_evidence.items()]), hide_index=True)
    fact("Hash chaining was described by Haber & Stornetta in 1991 for timestamping documents — years before Bitcoin made it famous.")

# --------------------------------------------------------------------------
elif page == "📊 Experiments":
    hero("📊 Experiments & Research Questions", "Reproducible experiments on a fresh lab each time, with ground truth.")
    tabs = st.tabs(["E1 Chain value", "E2 Governance", "E4 Recovery", "E5 Validation", "E6 Remediation", "E7 Scalability", "📝 RQ summary"])
    with tabs[0]:
        r = E.e1_chain_value()
        m = st.columns(3)
        kpi(m[0], "Precision@5 — CVSS ranking", f"{r['prec_cvss'] * 100:.0f}%", "findings that matter")
        kpi(m[1], "Precision@5 — SENTINEL-X", f"{r['prec_path'] * 100:.0f}%", "path-based ranking")
        kpi(m[2], "Relevant findings missed by CVSS top-5", len(r["missed_by_cvss"]), ", ".join(sorted(r["missed_by_cvss"]))[:40])
        st.write("")
        a, b = st.columns(2)
        a.dataframe(pd.DataFrame([dict(Rank=i + 1, Finding=v, CVSS=r["lab"].vulns[v]["cvss"], Matters="✅" if v in r["relevant"] else "❌")
                                  for i, v in enumerate(r["by_cvss"])]), hide_index=True)
        a.caption("Top-5 by isolated CVSS")
        b.dataframe(pd.DataFrame([dict(Rank=i + 1, Finding=v, PathRisk=r["vuln_path_score"][v], CVSS=r["lab"].vulns[v]["cvss"], Matters="✅")
                                  for i, v in enumerate(r["by_path"])]), hide_index=True)
        b.caption("Top-5 by SENTINEL-X path risk")
    with tabs[1]:
        r = E.e2_governance()
        st.metric("Admission decision accuracy", f"{r['accuracy'] * 100:.1f}%", f"{r['blocked']}/{r['n_unsafe']} unsafe blocked, {r['false_allow']} false allows")
        cats = pd.DataFrame(r["rows"]).groupby("Category").agg(Total=("Correct", "size"), Correct=("Correct", "sum")).reset_index()
        fig = px.bar(cats, x="Category", y=["Correct", "Total"], barmode="overlay", color_discrete_sequence=[C["green"], C["slate"]])
        st.plotly_chart(base_layout(fig, 340), key="e2")
    with tabs[2]:
        rows, p0 = E.e4_recovery()
        st.markdown(f"Base plan to **db-payments**: `{path_str([p0['steps'][0][0]] + [v for _, v in p0['steps']])}` — a failure is injected at each position.")
        dfe = pd.DataFrame(rows)
        st.dataframe(dfe, hide_index=True)
        m = st.columns(2)
        kpi(m[0], "Invalidation correctness", f"{dfe['Invalidation correct'].mean() * 100:.0f}%", "dependent capabilities removed")
        kpi(m[1], "Alternative re-plan success", f"{dfe['Alternative found'].mean() * 100:.0f}%", "goal still verified via another route")
    with tabs[3]:
        r = E.e5_validation()
        m = st.columns(4)
        kpi(m[0], "Precision", f"{r['precision']:.2f}", "verified paths")
        kpi(m[1], "Recall", f"{r['recall']:.2f}", "")
        kpi(m[2], "Accuracy", f"{r['accuracy']:.2f}", f"{r['total']} paths")
        kpi(m[3], "False-positive paths removed", f"{r['graph_only_fp']}", "vs graph-only analysis")
        st.write("")
        cm = [[r["tp"], r["fn"]], [r["fp"], r["tn"]]]
        fig = px.imshow(cm, text_auto=True, x=["Validated: real", "Validated: not real"], y=["Truth: real", "Truth: not real"],
                        color_continuous_scale=[[0, C["panel"]], [1, C["cyan"]]])
        a, b = st.columns([1, 1.4])
        a.plotly_chart(base_layout(fig, 320, "Confusion matrix"), key="cm")
        b.dataframe(pd.DataFrame(r["rows"]), hide_index=True)
    with tabs[4]:
        r = E.e6_remediation()
        fig = go.Figure()
        fig.add_trace(go.Bar(name="Controls needed", x=["SENTINEL-X", "CVSS-first"], y=[len(r["greedy"]), len(r["cvss"])], marker_color=[C["pink"], C["slate"]]))
        fig.add_trace(go.Bar(name="Total effort", x=["SENTINEL-X", "CVSS-first"], y=[sum(x["effort"] for x in r["greedy"]), sum(x["effort"] for x in r["cvss"])],
                             marker_color=[C["violet"], "#475569"]))
        fig.update_layout(barmode="group")
        st.plotly_chart(base_layout(fig, 340, f"To close all {r['n_paths']} attack paths"), key="e6")
    with tabs[5]:
        rows = E.e7_scaling()
        dfs = pd.DataFrame(rows)
        fig = px.line(dfs, x="Assets", y=["Full enumeration (ms)", "Best-path search (ms)"], markers=True,
                      color_discrete_sequence=[C["cyan"], C["pink"]])
        st.plotly_chart(base_layout(fig, 340, "Path recomputation time vs. environment size"), key="e7")
        st.dataframe(dfs, hide_index=True)
    with tabs[6]:
        e1, e2, e5, e6 = E.e1_chain_value(), E.e2_governance(), E.e5_validation(), E.e6_remediation()
        rows4, _ = E.e4_recovery()
        st.markdown(f"""
| RQ | Question | Result in this lab |
|---|---|---|
| RQ1 | Graph correlation vs isolated severity? | Precision@5 **{e1['prec_path']*100:.0f}%** vs **{e1['prec_cvss']*100:.0f}%** for CVSS |
| RQ2 | Does validation reduce false-positive paths? | **{e5['graph_only_fp']}** false path removed; precision **{e5['precision']:.2f}**, recall **{e5['recall']:.2f}** |
| RQ3 | Which controls reduce the most risk? | **{len(e6['greedy'])}** controls (effort {sum(x['effort'] for x in e6['greedy'])}) vs **{len(e6['cvss'])}** (effort {sum(x['effort'] for x in e6['cvss'])}) for CVSS-first |
| RQ4 | Detect new exposures quickly? | Change → recompute in **milliseconds** (see Continuous Monitor / E7) |
| RQ5 | Does the gate stop unsafe actions? | **{e2['blocked']}/{e2['n_unsafe']}** blocked, **{e2['false_allow']}** false allows, accuracy **{e2['accuracy']*100:.0f}%** |
| E4 | Recovery after failures | Invalidation correct **{sum(r['Invalidation correct'] for r in rows4)}/{len(rows4)}**, re-plan success **{sum(r['Alternative found'] for r in rows4)}/{len(rows4)}** |
""")
        st.caption("Results are on the synthetic controlled lab with known ground truth — not claims about real enterprise networks.")

# --------------------------------------------------------------------------
elif page == "🏆 Novelty & About":
    hero("🏆 What makes SENTINEL-X novel", "RECONGUARD's governed recon — upgraded into exposure control with proof of closure.")
    st.graphviz_chart("""
digraph G { rankdir=LR; bgcolor="transparent"; node [shape=box style="rounded,filled" fontname="Helvetica" fontcolor="#E2E8F0" color="#22D3EE" fillcolor="#0F1530"];
edge [color="#94A3B8"];
S [label="Scope &\\nEngagement"]; R [label="Recon /\\nFindings"]; N [label="Normalizer"]; G [label="Exposure\\nGraph" color="#A78BFA"];
P [label="Attack-Path Engine\\n+ AI Planner" color="#F472B6"]; A [label="Admission\\nGate" color="#F43F5E"]; X [label="Sandbox"];
V [label="Safe\\nValidation"]; K [label="Risk &\\nBlast Radius"]; O [label="Control\\nOptimizer" color="#FBBF24"]; M [label="Re-validate\\n→ CLOSED" color="#34D399"];
C [label="Continuous\\nMonitor"]; U [label="Evidence &\\nHash-chained Audit"];
S->R->N->G->P->A->V->K->O->M->C->G; X->A; A->U; V->U; M->U; }
""", width="stretch")
    st.markdown("""
| Capability | RECONGUARD (baseline) | **SENTINEL-X 2.0 (this work)** |
|---|---|---|
| Focus | Governed recon & chain validation | **Attack-path exposure management + verified remediation** |
| Reasoning | Capability/state model | Capability model **+ exposure graph + A\\* planner + Yen's k-most-probable paths** |
| Risk | Composed severity | **Explainable 6-factor path risk + blast radius** (live-tunable weights) |
| Remediation | Chain-level guidance | **Weighted set-cover optimizer** — fewest controls that break *all* paths |
| Closure | Findings report | **Re-validation closure proof + REOPENED detection** |
| Audit | Evidence logging | **SHA-256 hash-chained, tamper-evident log** with live integrity check |
| Operation | One-shot evaluation | **Continuous change detection & millisecond recomputation** |
""")
    st.markdown("#### 🔐 Safety & ethics")
    st.markdown("Synthetic lab only · no internet targets · no destructive exploitation · deterministic gate independent of any AI · "
                "typed tools only · target artifacts sandboxed · humans define scope.")
    st.markdown(f"<div style='color:{C['muted']}'>Built for the Artificial Intelligence course · Namal University · 2026</div>", unsafe_allow_html=True)
    fact("The AI techniques inside: **A-star search**, **STRIPS planning**, **Yen's k-shortest paths**, **greedy set-cover approximation** and **constraint checking** — classic AI, applied to a modern security problem.")
