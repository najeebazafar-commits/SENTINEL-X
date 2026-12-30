# 🛡️ SENTINEL-X 2.0
**Continuous Attack-Path Validation, Exposure Control & Security Verification Platform**

> *Find → Correlate → Prove → Break → Verify → Report*

SENTINEL-X doesn't just list vulnerabilities. It works out which **attack paths** actually reach the crown jewels, **checks them safely** in a controlled lab, picks the **smallest set of fixes** that breaks them, and gives **proof that each path is closed**.

## ▶️ Run it (WSL / Ubuntu)
```bash
cd SENTINEL-X
bash run.sh          # creates a venv, installs deps, runs the tests, starts the dashboard
```
Open **http://localhost:8501** in your Windows browser.

Manual way: `pip install -r requirements.txt && streamlit run app.py`
Tests only: `python -m pytest -q` (9 tests)

## ▶️ Run it (Windows PowerShell)
```powershell
cd SENTINEL-X
python -m pip install -r requirements.txt
python -m streamlit run app.py
```
Or double-click **run.bat**. If `python` is not recognised, use `py` instead. If port 8501 is busy, add `--server.port 8502`.

> If `python3 -m venv` fails, run `sudo apt install python3-venv` first.

## 🧠 AI techniques used
| Technique | Where |
|---|---|
| **A\* search** with an admissible heuristic over capability states (STRIPS-style planning) | AI Planner |
| **Failure invalidation + re-planning** (dependent capabilities removed) | AI Planner / E4 |
| **Yen's k-shortest paths** on cost = −log p (most probable attacks) | Attack Paths |
| **Weighted greedy Set Cover** (ln n approximation) | Control Optimizer |
| **Deterministic constraint checking**, default-deny | Admission Gate |
| **Graph reachability / BFS** | Blast Radius, Continuous Monitor |
| **Supervised ML (Random Forest / GBM / LogReg)** predicting step-success probability | ML Predictor |
| **Explainable weighted multi-factor risk model** (weights can be tuned live) | Risk scoring |

## 🤖 Machine-learning component
**Step-Success Predictor** (`sentinelx/ml.py`, page *🤖 ML Predictor*)
- **Task:** binary classification. Will a single attack step succeed?
- **Data:** 2,500 synthetic historical engagement records with 12 features: step type, zones, service, CVSS, public exploit, MFA, login required, segmentation, patch age, attacker privilege, monitoring.
- **Models:** Logistic Regression (baseline), Random Forest and Gradient Boosting, with a stratified 75/25 split and 5-fold CV.
- **Metrics:** ROC-AUC, accuracy, F1, Brier score, ROC curves, calibration curve, confusion matrix and permutation importance.
- **Result:** Random Forest is best (test ROC-AUC ≈ 0.80, CV 0.80 ± 0.02).
- **Integration:** the sidebar switch lets the whole platform (paths, A* planner, Live Attack, risk) run on ML-predicted probabilities instead of expert guesses.
- **Key insight:** ML *prioritises*, validation *proves*. For example, ML rates print-01's SMBv1 bug as likely to work, but lab validation shows the step is unreachable.

## 🔁 Reproducibility
- **Fixed seeds:** the ML dataset uses `seed=42`, the train/test split and 5-fold CV use `random_state=42`, and the models use `random_state=0`, so every run gives the same numbers.
- **Dataset:** no download is needed. `sentinelx/ml.py → make_dataset()` generates the 2,500 synthetic engagement records (12 features). To save a sample:
  ```bash
  python -c "from sentinelx.ml import make_dataset; make_dataset().head(50).to_csv('dataset_sample.csv', index=False)"
  ```
- **Expected ML results (625 test records):**

| Model | CV ROC-AUC | Test ROC-AUC | Accuracy | F1 | Brier ↓ |
|---|---|---|---|---|---|
| Logistic Regression (baseline) | 0.775 ± 0.022 | 0.771 | 0.776 | 0.857 | 0.158 |
| Gradient Boosting | 0.790 ± 0.021 | 0.787 | 0.773 | 0.853 | 0.154 |
| **Random Forest (selected)** | **0.801 ± 0.021** | **0.798** | **0.784** | **0.863** | **0.152** |

## 🏆 Novelty vs RECONGUARD
1. **Path-level, explainable risk.** Six factors, with a waterfall chart that shows how each score is built.
2. **Control optimizer.** Closes all 9 lab paths with **6 controls (effort 9)**. Patching by highest CVSS first needs **13 controls (effort 24)**, so effort drops by about 62%.
3. **Closure proof + REOPENED detection.** Fixed paths are re-checked, and paths that come back after configuration drift are flagged.
4. **Tamper-evident audit.** The log is a SHA-256 hash chain with a live integrity check and a tamper demo.
5. **Validation removes false positives.** The SSRF path looks likely on the graph, but validation marks it **REFUTED**.

## 📊 Experiments (built-in page)
- E1: CVSS ranking vs path-based ranking
- E2: admission gate under 25 adversarial proposals
- E4: recovery after failures
- E5: validation precision and recall
- E6: remediation (greedy vs CVSS-first)
- E7: scalability

## 🗂️ Structure
```
SENTINEL-X/
├── app.py                 # Streamlit dashboard (14 pages incl. Live Attack Mode)
├── sentinelx/
│   ├── lab.py             # synthetic enterprise lab: assets, vulns, identities, edges, controls
│   ├── engine.py          # exposure graph, paths, risk, validation, blast radius, remediation, monitor
│   ├── planner.py         # A* capability planner + failure recovery
│   ├── gate.py            # typed tools, admission gate, artifact sandbox
│   ├── optimizer.py       # set-cover control optimizer + CVSS baseline
│   ├── audit.py           # hash-chained audit log
│   ├── experiments.py     # E1–E7
│   └── viz.py             # Plotly visuals / theme
├── tests/test_core.py
├── requirements.txt
└── run.sh
```

## 🎬 Demo script (5 min)
0. **🧭 Guided Tour** — press the big button on each step, then Next ➜ (9 steps, the whole story).
0. **🔴 Live Attack Mode** — target db-customer → ▶️ Launch attack (AI hits a dead end, re-plans, breaches) → 🛡️ Defend & replay (attack BLOCKED).
1. **Mission Control.** 9 paths reach 3 crown jewels. Point at print-01: CVSS 9.8, but no path reaches it.
2. **Attack Paths.** Click *Validate ALL*. One path turns REFUTED and the rest become VERIFIED. Open #1 and walk through the radar, the waterfall and each step.
3. **AI Planner.** Goal db-customer. The planner tries SSRF, it fails, the capability is invalidated, and it re-plans through svc-api.
4. **Admission Gate.** Try `8.8.8.8`, then `exploit_rce`, then port `22; rm -rf /`. All are refused. Then run the battery: 100%.
5. **Sandbox.** Check deploy.sh and it comes back MALICIOUS (reverse shell).
6. **Control Optimizer.** Show the residual-risk curve, then apply C-06. The path is CLOSED and closure proof is shown.
7. **Continuous Monitor.** Re-grant the svc-api permission and a 🔴 REOPENED alert appears.
8. **Audit.** Verify the chain, tamper with one record, and the chain shows BROKEN.

## 🔐 Safety & scope
Everything runs on a **synthetic lab**. There are no real hosts, credentials or data, no internet scanning and no exploitation. Validation is simulated against lab ground truth using typed, read-only checks. Sandbox characterization is static, and the container lifecycle is simulated. In the full FYP, Nmap/Nuclei/Docker/Neo4j plug in behind the same interfaces.

## 🙏 Credits
Open-source libraries used (all under their own licences):
- [Streamlit](https://streamlit.io): dashboard
- [NetworkX](https://networkx.org): graph storage, Yen's k-shortest paths (`shortest_simple_paths`) and BFS
- [scikit-learn](https://scikit-learn.org): ML pipelines, models, cross-validation and metrics
- [pandas](https://pandas.pydata.org) and [NumPy](https://numpy.org): data handling
- [Plotly](https://plotly.com/python/): charts
- [pytest](https://pytest.org): automated tests

Algorithms follow their original papers: A* (Hart, Nilsson and Raphael, 1968), Yen's k-shortest paths (Yen, 1971), greedy set cover (Chvátal, 1979), Random Forests (Breiman, 2001) and Gradient Boosting (Friedman, 2001). All other code was written by the author.

**Author:** Najeeba (NUM-BSCS-2024-61), Namal University Mianwali, Artificial Intelligence course project.

