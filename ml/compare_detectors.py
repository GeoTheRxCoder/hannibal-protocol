"""Offline detector comparison for the Scipio loop (study, compare, adapt).

Compares K-Means candidates (k = 4, 8, 12) against the two required
baselines - rules only and IsolationForest novelty detection - on a held-out,
labeled set, with grouped bootstrap confidence intervals.

Inputs (CSV):
  train-benign / calibrate-benign: the eight FEATURES columns
  heldout: FEATURES + is_malicious (0/1) + device_id + group_id + window_end_ms
           group_id = incident (malicious) or lineage/session (benign); windows
           in one group are resampled together, never individually.
           Optional: threat_family (per-family incident recall, SPEC-001 GR v1.1 §4.5)
           and cohort_id (per-cohort results and the §4.5 data requirement).

Every learned detector is also compared with the incumbent (default: rules_only)
by a paired grouped bootstrap of the incident-recall difference, candidate minus
incumbent: the quantity the model-promotion rule in SPEC-001 GR v1.1 §4.2 tests.

Output: JSON report. Nothing here is deployed; a passing report is one input
to ml/shadow_gate.py, which is one input to a human release decision.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score

from features import FEATURES
from train_kmeans import load_feature_matrix, score, train

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from evaluation.stats import wilson  # noqa: E402  (repo root added above)

EPISODE_GAP_MS = 10 * 60_000
DAY_MS = 86_400_000
MIN_COHORTS = 3                 # SPEC-001 GR v1.1 §4.5, retained from v0.6
MIN_BENIGN_ENDPOINT_DAYS = 300  # SPEC-001 GR v1.1 §4.5, retained from v0.6


# ----------------------------------------------------------------- detectors

def rules_only_scores(x: np.ndarray) -> np.ndarray:
    """Transparent baseline: count of simple raw-telemetry rules that fire."""
    col = {f: i for i, f in enumerate(FEATURES)}
    r1 = (x[:, col["unsigned_executable_starts"]] > 0) & (x[:, col["persistence_changes"]] > 0)
    r2 = (x[:, col["new_executable_hashes_30d"]] > 0) & (x[:, col["unique_remote_destinations"]] >= 5)
    r3 = x[:, col["os_denied_connection_attempts"]] >= 10
    r4 = x[:, col["max_process_lineage_depth"]] >= 6
    return (r1.astype(int) + r2 + r3 + r4).astype(float)


def kmeans_detector(train_x, cal_x, k):
    art = train(train_x, cal_x, k=k)
    def scorer(x):
        out = [score(art, row) for row in x]
        return (np.array([o["anomaly_ratio"] for o in out]),
                np.array([o["out_of_training_support"] for o in out]))
    return art["model_id"], scorer, 1.0


def iforest_detector(train_x, cal_x, quantile=0.995):
    model = IsolationForest(n_estimators=200, random_state=42).fit(np.log1p(train_x))
    s = lambda x: -model.score_samples(np.log1p(x))
    threshold = float(np.quantile(s(cal_x), quantile))  # benign-calibrated, like the K-Means thresholds
    return "iforest", (lambda x: (s(x), np.zeros(len(x), dtype=bool))), threshold


# ------------------------------------------------------------------- metrics

def alert_episodes(frame: pd.DataFrame, flagged: np.ndarray) -> int:
    """Consecutive flagged windows on one device within EPISODE_GAP_MS are ONE episode."""
    episodes = 0
    f = frame.assign(_flag=flagged).loc[lambda d: d["_flag"]].sort_values(["device_id", "window_end_ms"])
    for _, g in f.groupby("device_id"):
        t = g["window_end_ms"].to_numpy()
        episodes += 1 + int(np.sum(np.diff(t) > EPISODE_GAP_MS))
    return episodes


def flag(s: np.ndarray, threshold: float) -> np.ndarray:
    return s > threshold if threshold > 0 else s >= 1


def metrics(frame: pd.DataFrame, s: np.ndarray, threshold: float) -> dict:
    y = frame["is_malicious"].to_numpy(dtype=int)
    flagged = flag(s, threshold)
    benign = frame[y == 0]
    device_days = max(1, benign.groupby(["device_id", benign["window_end_ms"] // DAY_MS]).ngroups)
    tp = int(np.sum(flagged & (y == 1)))
    fp = int(np.sum(flagged & (y == 0)))
    malicious_groups = frame.loc[y == 1, "group_id"].unique()
    detected_groups = frame.loc[(y == 1) & flagged, "group_id"].unique()
    return {
        "average_precision": float(average_precision_score(y, s)) if len(set(y)) == 2 else float("nan"),
        "precision_at_threshold": tp / (tp + fp) if tp + fp else 0.0,
        "window_recall_at_threshold": tp / max(1, int(np.sum(y == 1))),
        "incident_recall_at_threshold": len(detected_groups) / max(1, len(malicious_groups)),
        "false_positive_windows_per_1000_benign": 1000 * fp / max(1, int(np.sum(y == 0))),
        "false_alert_episodes_per_endpoint_day": alert_episodes(benign, flagged[y == 0]) / device_days,
    }


def grouped_bootstrap(frame: pd.DataFrame, s: np.ndarray, threshold: float, n: int = 200, seed: int = 7) -> dict:
    """Resample whole groups (incident / lineage), not overlapping 60-second windows."""
    rng = np.random.default_rng(seed)
    groups = frame["group_id"].unique()
    idx_by_group = {g: np.flatnonzero(frame["group_id"].to_numpy() == g) for g in groups}
    keys = ("average_precision", "incident_recall_at_threshold", "false_alert_episodes_per_endpoint_day")
    samples = {k: [] for k in keys}
    for _ in range(n):
        pick = rng.choice(groups, size=len(groups), replace=True)
        idx = np.concatenate([idx_by_group[g] for g in pick])
        sub = frame.iloc[idx].reset_index(drop=True)
        if sub["is_malicious"].nunique() < 2:
            continue
        # Re-key resampled groups so duplicates count as separate incidents.
        sub["group_id"] = np.repeat(np.arange(len(pick)), [len(idx_by_group[g]) for g in pick])
        m = metrics(sub, s[idx], threshold)
        for k in keys:
            samples[k].append(m[k])
    return {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] if v else None
            for k, v in samples.items()}


def detected_incidents(frame: pd.DataFrame, flagged: np.ndarray) -> pd.Series:
    """Per malicious group: True when any of its windows is flagged."""
    mal = frame["is_malicious"].to_numpy(dtype=int) == 1
    return pd.Series(flagged[mal], index=frame.loc[mal, "group_id"].to_numpy()).groupby(level=0).any()


def paired_recall_difference(frame: pd.DataFrame, flagged_candidate: np.ndarray, flagged_incumbent: np.ndarray,
                             n: int = 1000, seed: int = 11) -> dict:
    """Candidate minus incumbent incident recall, with a paired grouped bootstrap 95% interval.

    The same resampled incidents are scored for both detectors, so the interval reflects the
    difference itself rather than two independent intervals (SPEC-001 GR v1.1 §4.2)."""
    dc = detected_incidents(frame, flagged_candidate)
    di = detected_incidents(frame, flagged_incumbent).reindex(dc.index)
    c, i = dc.to_numpy(dtype=float), di.to_numpy(dtype=float)
    if len(c) == 0:
        return {"point": None, "ci95": None, "incidents": 0}
    rng = np.random.default_rng(seed)
    diffs = []
    for _ in range(n):
        pick = rng.integers(0, len(c), len(c))
        diffs.append(c[pick].mean() - i[pick].mean())
    return {"point": float(c.mean() - i.mean()),
            "ci95": [float(np.percentile(diffs, 2.5)), float(np.percentile(diffs, 97.5))],
            "incidents": int(len(c)), "bootstrap_samples": n,
            "method": "paired grouped bootstrap over malicious incidents (percentile interval)"}


def _wilson_entry(k: int, n: int) -> dict:
    ci = wilson(k, n)
    return {"detected": k, "incidents": n, "recall": k / n if n else None, "ci95": list(ci) if ci else None,
            "ci_method": "wilson" if ci else None}


def by_family(frame: pd.DataFrame, flagged: np.ndarray) -> dict | None:
    if "threat_family" not in frame.columns:
        return None
    det = detected_incidents(frame, flagged)
    fam = frame.loc[frame["is_malicious"] == 1].groupby("group_id")["threat_family"].first()
    out = {}
    for family, groups in fam.groupby(fam).groups.items():
        hits = det.reindex(groups)
        out[str(family)] = _wilson_entry(int(hits.sum()), int(len(hits)))
    return out


def by_cohort(frame: pd.DataFrame, flagged: np.ndarray) -> dict | None:
    if "cohort_id" not in frame.columns:
        return None
    out = {}
    for cohort, idx in frame.groupby("cohort_id").indices.items():
        sub = frame.iloc[idx]
        f = flagged[idx]
        y = sub["is_malicious"].to_numpy(dtype=int)
        det = detected_incidents(sub, f)
        benign = sub[y == 0]
        days = max(1, benign.groupby(["device_id", benign["window_end_ms"] // DAY_MS]).ngroups) if len(benign) else 0
        out[str(cohort)] = {**_wilson_entry(int(det.sum()), int(len(det))),
                            "false_alert_episodes_per_endpoint_day":
                                (alert_episodes(benign, f[y == 0]) / days) if days else None}
    return out


def data_sufficiency(frame: pd.DataFrame) -> dict:
    """SPEC-001 GR v1.1 §4.5: three endpoint cohorts and 300 combined benign endpoint-days."""
    benign = frame[frame["is_malicious"] == 0]
    endpoint_days = int(benign.groupby(["device_id", benign["window_end_ms"] // DAY_MS]).ngroups)
    cohorts = int(frame["cohort_id"].nunique()) if "cohort_id" in frame.columns else None
    reasons = []
    if cohorts is None:
        reasons.append("no cohort_id column: cohorts cannot be counted")
    elif cohorts < MIN_COHORTS:
        reasons.append(f"{cohorts} cohorts < {MIN_COHORTS}")
    if endpoint_days < MIN_BENIGN_ENDPOINT_DAYS:
        reasons.append(f"{endpoint_days} benign endpoint-days < {MIN_BENIGN_ENDPOINT_DAYS}")
    return {"cohorts": cohorts, "benign_endpoint_days": endpoint_days, "min_cohorts": MIN_COHORTS,
            "min_benign_endpoint_days": MIN_BENIGN_ENDPOINT_DAYS, "sufficient": not reasons, "reasons": reasons,
            "meaning": "Below these minimums the report supports engineering comparison only, not ML effectiveness claims."}


def compare(train_x: np.ndarray, cal_x: np.ndarray, heldout: pd.DataFrame, ks=(4, 8, 12),
            bootstrap: int = 200, incumbent: str = "rules_only") -> dict:
    required = set(FEATURES) | {"is_malicious", "device_id", "group_id", "window_end_ms"}
    missing = required - set(heldout.columns)
    if missing:
        raise ValueError(f"Held-out set is missing columns: {sorted(missing)}")
    if heldout["is_malicious"].nunique() < 2:
        raise ValueError("Held-out set needs both benign and malicious windows")
    x = heldout[FEATURES].to_numpy(dtype=float)
    if not np.isfinite(x).all() or (x < 0).any():
        raise ValueError("Held-out features must be finite and nonnegative")

    detectors = [("rules_only", "rules", lambda z: (rules_only_scores(z), np.zeros(len(z), bool)), 0.0)]
    for k in ks:
        mid, f, thr = kmeans_detector(train_x, cal_x, k)
        detectors.append((f"kmeans_k{k}", mid, f, thr))
    detectors.append(("isolation_forest",) + iforest_detector(train_x, cal_x))

    if incumbent not in {d[0] for d in detectors}:
        raise ValueError(f"unknown incumbent detector {incumbent!r}")
    results, flagged_by = {}, {}
    for name, model_id, fn, thr in detectors:
        s, oos = fn(x)
        m = metrics(heldout, s, thr)
        m["out_of_support_fraction"] = float(np.mean(oos))
        m["model_id"] = model_id
        m["ci95_grouped_bootstrap"] = grouped_bootstrap(heldout, s, thr, n=bootstrap)
        flagged_by[name] = flag(s, thr)
        m["incident_recall_by_family"] = by_family(heldout, flagged_by[name])
        m["by_cohort"] = by_cohort(heldout, flagged_by[name])
        results[name] = m
    differences = {name: paired_recall_difference(heldout, flagged_by[name], flagged_by[incumbent],
                                                  n=max(bootstrap, 200))
                   for name in results if name != incumbent}

    digest = hashlib.sha256(pd.util.hash_pandas_object(heldout, index=False).values.tobytes()).hexdigest()
    return {
        "heldout_sha256": digest,
        "heldout_windows": int(len(heldout)),
        "heldout_groups": int(heldout["group_id"].nunique()),
        "incumbent": incumbent,
        "paired_recall_difference": differences,
        "data_sufficiency": data_sufficiency(heldout),
        "detectors": results,
        "limits": ("Offline, held-out, window-level and incident-level metrics on the supplied data only. "
                   "Not a measurement of real-world protection. Severity and confidence remain uncalibrated "
                   "until a calibration study on representative endpoints is signed off."),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train-benign", required=True)
    ap.add_argument("--calibrate-benign", required=True)
    ap.add_argument("--heldout", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--bootstrap", type=int, default=200)
    ap.add_argument("--incumbent", default="rules_only", help="detector the candidates are compared against")
    a = ap.parse_args()
    report = compare(load_feature_matrix(a.train_benign), load_feature_matrix(a.calibrate_benign),
                     pd.read_csv(a.heldout), bootstrap=a.bootstrap, incumbent=a.incumbent)
    pathlib.Path(a.out).write_text(json.dumps(report, indent=2) + "\n")
    print("Offline comparison written (not a deployment decision):", a.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
