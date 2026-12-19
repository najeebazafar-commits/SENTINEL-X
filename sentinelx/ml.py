"""
ML Step-Success Predictor.

Problem   : given the features of ONE attack step (edge), predict the
            probability that it succeeds — instead of an expert typing p by hand.
Data      : synthetic 'historical engagement records' (no real data). Labels
            come from a hidden ground-truth function with interactions + noise,
            so a model must actually LEARN the pattern (MFA kills credential
            attacks, public exploits boost high-CVSS bugs, segmentation blocks
            routes, ...). The hidden function is never shown to the models.
Models    : Logistic Regression (baseline), Random Forest, Gradient Boosting.
Evaluation: stratified train/test split + 5-fold cross-validation, accuracy,
            F1, ROC-AUC, Brier score (calibration).
Use       : the best model predicts p for every edge of the lab; the planner,
            Yen's search and the risk model can then run on ML probabilities.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix, f1_score,
                             roc_auc_score, roc_curve)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

KINDS = ["exploit", "route", "credential", "phishing", "permission"]
ZONES = ["Internet", "DMZ", "Internal", "Identity", "Data"]
PORT_CLASSES = ["web", "database", "admin", "remote", "mail", "other"]
CAT = ["kind", "src_zone", "dst_zone", "port_class"]
NUM = ["cvss", "public_exploit", "mfa", "auth_required", "segmentation", "patch_age_days",
       "src_privilege", "monitoring"]
FEATURES = CAT + NUM


def port_class(port: int) -> str:
    return {443: "web", 80: "web", 8443: "web", 5432: "database", 6379: "database", 8080: "admin",
            3000: "admin", 22: "remote", 3389: "remote", 25: "mail"}.get(port, "other")


def _hidden_truth(df: pd.DataFrame, rng) -> np.ndarray:
    """Ground-truth success logit — hidden from the models."""
    z = np.full(len(df), -0.4)
    k = df["kind"].values
    z += np.select([k == "exploit", k == "route", k == "credential", k == "phishing", k == "permission"],
                   [0.0, 1.6, 0.6, -0.6, 1.4])
    z += 0.35 * (df["cvss"].values - 5) * (k == "exploit")
    z += 1.3 * df["public_exploit"].values * (df["cvss"].values >= 7)            # interaction
    z -= 2.6 * df["mfa"].values * np.isin(k, ["credential", "phishing"])          # MFA kills cred attacks
    z -= 0.9 * df["auth_required"].values * (k == "exploit")
    z -= 2.2 * df["segmentation"].values * (k == "route")                         # segmentation blocks routes
    z += 0.006 * np.minimum(df["patch_age_days"].values, 365)
    z += 0.012 * (df["src_privilege"].values - 40) * (k == "permission")
    z -= 0.8 * df["monitoring"].values
    z += 0.5 * (df["src_zone"].values == "DMZ") - 0.4 * (df["dst_zone"].values == "Data")
    z += rng.normal(0, 0.6, len(df))                                              # real-world noise
    return 1 / (1 + np.exp(-z))


def make_dataset(n: int = 2500, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    kind = rng.choice(KINDS, n, p=[0.32, 0.22, 0.18, 0.12, 0.16])
    cvss = np.where(kind == "exploit", np.clip(rng.normal(7.2, 1.6, n), 2, 10), 0).round(1)
    df = pd.DataFrame(dict(
        kind=kind,
        src_zone=rng.choice(ZONES[:4], n, p=[0.25, 0.3, 0.3, 0.15]),
        dst_zone=rng.choice(ZONES[1:], n, p=[0.25, 0.35, 0.15, 0.25]),
        port_class=rng.choice(PORT_CLASSES, n),
        cvss=cvss,
        public_exploit=(rng.random(n) < np.where(cvss >= 7, 0.55, 0.15)).astype(int) * (kind == "exploit"),
        mfa=(rng.random(n) < 0.35).astype(int),
        auth_required=(rng.random(n) < 0.4).astype(int),
        segmentation=(rng.random(n) < 0.3).astype(int),
        patch_age_days=rng.integers(0, 720, n),
        src_privilege=rng.integers(5, 100, n),
        monitoring=(rng.random(n) < 0.45).astype(int),
    ))
    p = _hidden_truth(df, rng)
    df["success"] = (rng.random(n) < p).astype(int)
    return df


def _pipe(model):
    pre = ColumnTransformer([("cat", OneHotEncoder(handle_unknown="ignore"), CAT),
                             ("num", StandardScaler(), NUM)])
    return Pipeline([("pre", pre), ("clf", model)])


MODELS = {
    "Logistic Regression": lambda: LogisticRegression(max_iter=2000),
    "Random Forest": lambda: RandomForestClassifier(n_estimators=150, min_samples_leaf=4, random_state=0, n_jobs=-1),
    "Gradient Boosting": lambda: GradientBoostingClassifier(n_estimators=150, max_depth=3, learning_rate=0.08, random_state=0),
}


def train_all(df: pd.DataFrame | None = None, seed: int = 42) -> dict:
    df = make_dataset(seed=seed) if df is None else df
    X, y = df[FEATURES], df["success"]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, stratify=y, random_state=seed)
    cv = StratifiedKFold(5, shuffle=True, random_state=seed)
    results, fitted = [], {}
    for name, mk in MODELS.items():
        pipe = _pipe(mk())
        cv_auc = cross_val_score(pipe, Xtr, ytr, cv=cv, scoring="roc_auc")
        pipe.fit(Xtr, ytr)
        prob = pipe.predict_proba(Xte)[:, 1]
        pred = (prob >= 0.5).astype(int)
        fpr, tpr, _ = roc_curve(yte, prob)
        results.append(dict(Model=name, **{"CV ROC-AUC": cv_auc.mean(), "CV ± std": cv_auc.std(),
                                           "Test ROC-AUC": roc_auc_score(yte, prob), "Test accuracy": accuracy_score(yte, pred),
                                           "Test F1": f1_score(yte, pred), "Brier (lower=better)": brier_score_loss(yte, prob)}),
                       )
        fitted[name] = dict(pipe=pipe, prob=prob, pred=pred, fpr=fpr, tpr=tpr, cm=confusion_matrix(yte, pred))
    res = pd.DataFrame(results).sort_values("Test ROC-AUC", ascending=False).reset_index(drop=True)
    best = res.iloc[0]["Model"]
    imp = permutation_importance(fitted[best]["pipe"], Xte, yte, n_repeats=5, random_state=seed, scoring="roc_auc")
    importance = pd.DataFrame(dict(Feature=FEATURES, Importance=imp.importances_mean)).sort_values("Importance", ascending=False)
    # calibration bins for best model
    pb = fitted[best]["prob"]
    bins = np.linspace(0, 1, 11)
    idx = np.clip(np.digitize(pb, bins) - 1, 0, 9)
    calib = pd.DataFrame(dict(pred=pb, real=yte.values, bin=idx)).groupby("bin").agg(
        Predicted=("pred", "mean"), Observed=("real", "mean"), Count=("real", "size")).reset_index()
    return dict(data=df, results=res, fitted=fitted, best=best, importance=importance, calib=calib,
                n_train=len(Xtr), n_test=len(Xte), y_test=yte)


# --------------------------------------------------------------------------- lab integration
def edge_features(lab, u: str, v: str) -> dict:
    e = lab.edges[(u, v)]
    via = e["via"]
    vuln = lab.vulns.get(via)
    cvss = vuln["cvss"] if (vuln and e["kind"] == "exploit") else 0.0
    src_zone = lab.nodes[u]["zone"]
    return dict(
        kind=e["kind"], src_zone=src_zone if src_zone in ZONES else "Internal",
        dst_zone=lab.nodes[v]["zone"], port_class=port_class(e.get("port", 0)),
        cvss=cvss,
        public_exploit=int(bool(vuln) and vuln.get("cve", "-") not in ("-",) and cvss >= 7),
        mfa=int(e.get("mfa", 0)),
        auth_required=int(e.get("auth_required", 0)),
        segmentation=int(e.get("segmentation", 0)),
        patch_age_days=int(e.get("patch_age_days", 180)),
        src_privilege=int(lab.nodes[u]["priv"]),
        monitoring=int(e.get("monitoring", 0)),
    )


def predict_edges(lab, pipe) -> dict:
    keys = list(lab.edges)
    X = pd.DataFrame([edge_features(lab, u, v) for u, v in keys])[FEATURES]
    probs = pipe.predict_proba(X)[:, 1]
    return {k: float(np.clip(p, 0.02, 0.99)) for k, p in zip(keys, probs)}


def predict_one(pipe, feats: dict) -> float:
    return float(pipe.predict_proba(pd.DataFrame([feats])[FEATURES])[:, 1][0])
