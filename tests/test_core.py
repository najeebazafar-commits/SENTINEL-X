"""Unit tests — run with:  pytest -q"""
from sentinelx.engine import Lab
from sentinelx.gate import Proposal
from sentinelx import experiments as E, planner, optimizer


def test_paths_exist_and_ranked():
    lab = Lab()
    ps = lab.paths()
    assert len(ps) >= 5
    assert all(ps[i]["risk"] >= ps[i + 1]["risk"] for i in range(len(ps) - 1))
    assert {p["target"] for p in ps} == set(lab.crown_jewels())


def test_gate_blocks_all_unsafe():
    r = E.e2_governance()
    assert r["false_allow"] == 0 and r["accuracy"] == 1.0


def test_gate_param_injection():
    lab = Lab()
    d = lab.gate.check(Proposal("tcp_reach", "reach", "10.10.1.11", 1, {"port": "22; rm -rf /"}), 40, {})
    assert not d.allow and d.code == "R-PARAM"


def test_validation_refutes_false_positive():
    lab = Lab()
    ssrf = next(p for p in lab.paths() if p["nodes"] == ["INTERNET", "web-01", "api-01", "db-customer"])
    assert lab.validate_path(ssrf)["state"] == "REFUTED"


def test_planner_recovers():
    lab = Lab()
    res = planner.execute_with_recovery(lab, "db-customer")
    assert res["success"]
    assert any(t["type"] == "fail" for t in res["trace"])


def test_optimizer_breaks_everything_and_beats_cvss():
    lab = Lab()
    ps = lab.paths()
    g, _ = optimizer.greedy_plan(lab, ps)
    c, _ = optimizer.cvss_first_plan(lab, ps)
    for x in g:
        lab.apply_control(x["control"])
    assert lab.paths() == []
    assert sum(x["effort"] for x in g) < sum(x["effort"] for x in c)


def test_closed_path_reopens():
    lab = Lab()
    lab.apply_control("C-06")
    r = lab.apply_change("🔓 Developer re-grants svc-api 'read-all' on Customer DB")
    assert len(r["reopened"]) == 1


def test_audit_chain_detects_tamper():
    lab = Lab()
    lab.validate_path(lab.paths()[0])
    assert lab.audit.verify()[0]
    lab.audit.tamper(2, "ALLOW (edited)")
    assert not lab.audit.verify()[0]


def test_ml_models_learn_and_plug_in():
    from sentinelx import ml
    r = ml.train_all()
    assert r["results"].iloc[0]["Test ROC-AUC"] > 0.75
    pipe = r["fitted"][r["best"]]["pipe"]
    lab = Lab()
    lab.use_probabilities("ml", pipe)
    assert all(0 < e["p"] < 1 for e in lab.edges.values())
    assert len(lab.paths()) >= 5
    lab.use_probabilities("expert")
    assert lab.edges[("INTERNET", "web-01")]["p"] == 0.85
