"""Extended, threshold-independent evaluation of the WP5 synthetic telemetry study.

Reads the committed repository CSV and reuses the repository's own attack
transformations and MAD baseline so that the single-threshold numbers match
attack_detection_evaluation.csv exactly. Adds:
  * ROC-AUC and PR-AUC per scenario (Isolation Forest score, MAD max-|z| score)
  * variability over 20 Isolation Forest seeds
  * sensitivity of recall/FPR to the contamination parameter
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve

REPO = Path(sys.argv[1])
OUT = Path(sys.argv[2]); OUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(REPO / "demo" / "failsafe_car"))
import evaluate_attack_detection as ev  # noqa: E402

df = pd.read_csv(REPO / "demo/failsafe_car/data/vehicle_telemetry.csv", parse_dates=["timestamp"])
normal = df.loc[df["is_anomaly"] == 0].sort_values("timestamp").reset_index(drop=True)
split = int(len(normal) * 0.8)
train = normal.iloc[:split][ev.FEATURES].to_numpy(float)
held = normal.iloc[split:][ev.FEATURES].reset_index(drop=True)
scen = ev.scenario_samples(held)


def mad_score(tr, x):
    med = np.median(tr, 0); mad = np.median(np.abs(tr - med), 0)
    scale = 1.4826 * mad; std = np.std(tr, 0)
    scale = np.where(scale > 0, scale, np.where(std > 0, std, 1.0))
    return np.abs((x - med) / scale).max(1)


rows, curves = [], {}
for name, att in scen.items():
    x = np.vstack([held.to_numpy(float), att[ev.FEATURES].to_numpy(float)])
    y = np.r_[np.zeros(len(held)), np.ones(len(att))]
    aucs, recs, fprs = [], [], []
    for seed in range(20):
        m = IsolationForest(contamination=0.01, random_state=seed).fit(train)
        s = -m.score_samples(x)
        aucs.append(roc_auc_score(y, s))
        p = (m.predict(x) == -1).astype(int)
        recs.append(p[y == 1].mean()); fprs.append(p[y == 0].mean())
    m42 = IsolationForest(contamination=0.01, random_state=42).fit(train)
    s42 = -m42.score_samples(x)
    ms = mad_score(train, x)
    rows.append(dict(scenario=name,
                     if_roc_auc=roc_auc_score(y, s42), if_pr_auc=average_precision_score(y, s42),
                     if_roc_auc_mean20=float(np.mean(aucs)), if_roc_auc_sd20=float(np.std(aucs)),
                     if_recall_mean20=float(np.mean(recs)), if_recall_sd20=float(np.std(recs)),
                     if_fpr_mean20=float(np.mean(fprs)),
                     mad_roc_auc=roc_auc_score(y, ms), mad_pr_auc=average_precision_score(y, ms)))
    f1, t1, _ = roc_curve(y, s42); f2, t2, _ = roc_curve(y, ms)
    curves[name] = {"if": [f1.tolist(), t1.tolist()], "mad": [f2.tolist(), t2.tolist()]}

sens = []
for c in [0.001, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2]:
    m = IsolationForest(contamination=c, random_state=42).fit(train)
    for name, att in scen.items():
        x = np.vstack([held.to_numpy(float), att[ev.FEATURES].to_numpy(float)])
        y = np.r_[np.zeros(len(held)), np.ones(len(att))]
        p = (m.predict(x) == -1).astype(int)
        sens.append(dict(contamination=c, scenario=name, recall=p[y == 1].mean(), fpr=p[y == 0].mean()))

pd.DataFrame(rows).to_csv(OUT / "telemetry_auc.csv", index=False)
pd.DataFrame(sens).to_csv(OUT / "telemetry_contamination.csv", index=False)
json.dump(curves, open(OUT / "telemetry_roc.json", "w"))
print(pd.DataFrame(rows).round(3).to_string(index=False))
print(pd.DataFrame(sens).pivot(index="contamination", columns="scenario", values=["recall", "fpr"]).round(3))
print("train", len(train), "held", len(held))
