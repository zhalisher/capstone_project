"""Train the Random Forest detector and export it for the Go server.

Input is the CSV written by `vbtool dataset`. The script

1. splits the histories (runs) into training runs and held out test runs, so
   no test backup comes from a history the model has seen;
2. trains on normal backups and full encryption;
3. reports recall, false alarms, precision and F1 on the held out runs, for
   the model and for the two baseline rules, plus the harder partial and slow
   attacks, which the model never trained on;
4. writes the model as JSON (read by internal/anomaly/forest.go), the metrics
   and golden predictions for the Go equivalence test T23.

Usage: python ml/train.py features.csv --out ml/models
"""
import argparse
import csv
import datetime
import json
import os

import numpy as np
from sklearn.ensemble import RandomForestClassifier

FEATURES = ["reuse_ratio", "new_entropy_mean", "high_entropy_share", "changed_files",
            "new_files", "deleted_files", "header_mismatch", "size_change",
            "new_bytes_ratio", "unknown_ext"]
# Same thresholds as internal/anomaly/threshold.go
ENTROPY_MIN = 7.8
REUSE_MAX = 0.2


def load(path):
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    X = np.array([[float(r[k]) for k in FEATURES] for r in rows])
    y = np.array([int(r["label"]) for r in rows])
    run = np.array([int(r["run"]) for r in rows])
    scen = np.array([r["scenario"] for r in rows])
    return X, y, run, scen


def scores(pred, y):
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"recall": round(recall, 4), "false_alarm_rate": round(fpr, 4),
            "precision": round(precision, 4), "f1": round(f1, 4),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def export(model, threshold, version):
    trees = []
    for est in model.estimators_:
        t = est.tree_
        value = []
        for v in t.value:
            counts = v[0]
            total = counts.sum()
            # column 1 is the "encrypted" class
            value.append(float(counts[list(model.classes_).index(1)] / total) if total else 0.0)
        trees.append({
            "feature": [int(x) for x in t.feature],
            "threshold": [float(x) for x in t.threshold],
            "left": [int(x) for x in t.children_left],
            "right": [int(x) for x in t.children_right],
            "value": value,
        })
    return {"version": version, "trained_at": datetime.date.today().isoformat(),
            "features": FEATURES, "threshold": threshold, "trees": trees}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("csv")
    p.add_argument("--out", default="ml/models")
    p.add_argument("--version", default="model-v1")
    p.add_argument("--trees", type=int, default=50)
    p.add_argument("--depth", type=int, default=6)
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--test-share", type=float, default=0.3)
    p.add_argument("--seed", type=int, default=42)
    a = p.parse_args()

    X, y, run, scen = load(a.csv)
    runs = np.unique(run)
    rng = np.random.default_rng(a.seed)
    test_runs = set(rng.choice(runs, size=max(1, int(len(runs) * a.test_share)), replace=False).tolist())
    is_test = np.array([r in test_runs for r in run])
    trainable = np.isin(scen, ["normal", "full"])

    model = RandomForestClassifier(n_estimators=a.trees, max_depth=a.depth, min_samples_leaf=2,
                                   class_weight="balanced", random_state=a.seed)
    model.fit(X[~is_test & trainable], y[~is_test & trainable])

    proba = model.predict_proba(X)[:, list(model.classes_).index(1)]
    pred_model = (proba >= a.threshold).astype(int)
    pred_entropy = (X[:, 1] >= ENTROPY_MIN).astype(int)
    pred_reuse = (X[:, 0] <= REUSE_MAX).astype(int)

    main_set = is_test & trainable
    metrics = {"data": os.path.basename(a.csv), "rows": int(len(y)),
               "train_rows": int((~is_test & trainable).sum()), "test_rows": int(main_set.sum()),
               "test_runs": sorted(int(r) for r in test_runs), "threshold": a.threshold,
               "model": {}, "entropy_rule": {}, "dedup_ratio_rule": {}}
    for name, pred in [("model", pred_model), ("entropy_rule", pred_entropy), ("dedup_ratio_rule", pred_reuse)]:
        metrics[name]["full_vs_normal"] = scores(pred[main_set], y[main_set])
        for hard in ["partial", "slow"]:
            sel = is_test & (scen == hard)
            metrics[name][hard + "_recall"] = round(float(pred[sel].mean()), 4) if sel.any() else None
    metrics["feature_importance"] = {f: round(float(v), 4) for f, v in zip(FEATURES, model.feature_importances_)}

    os.makedirs(a.out, exist_ok=True)
    model_path = os.path.join(a.out, a.version + ".json")
    with open(model_path, "w") as f:
        json.dump(export(model, a.threshold, a.version), f, separators=(",", ":"))
    with open(os.path.join(a.out, "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2)
    with open(os.path.join(a.out, "golden.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(FEATURES + ["proba"])
        for i in np.where(is_test)[0]:
            w.writerow([repr(float(v)) for v in X[i]] + [repr(float(proba[i]))])
    print(json.dumps({k: metrics[k] for k in ["model", "entropy_rule", "dedup_ratio_rule"]}, indent=2))
    print("wrote", model_path)


if __name__ == "__main__":
    main()
