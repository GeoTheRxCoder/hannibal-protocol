import numpy as np
import pandas as pd
from features import FEATURES
from compare_detectors import compare, alert_episodes, paired_recall_difference, data_sufficiency
from shadow_gate import decide

rng = np.random.default_rng(3)

def benign(n):
    return np.column_stack([rng.poisson(2, n), rng.poisson(3, n), rng.poisson(6, n), rng.binomial(1, .02, n),
                            rng.binomial(1, .01, n), rng.poisson(.2, n), rng.integers(1, 4, n), rng.binomial(1, .05, n)]).astype(float)

def malicious(n):
    return np.column_stack([rng.poisson(15, n), rng.poisson(25, n), rng.poisson(60, n), rng.poisson(3, n),
                            rng.poisson(2, n), rng.poisson(12, n), rng.integers(5, 9, n), rng.poisson(4, n)]).astype(float)

FAMILIES = ["ransomware_precursor", "c2_egress"]

def heldout():
    rows = []
    for d in range(6):
        for g in range(8):
            x = benign(5)
            for i, r in enumerate(x):
                rows.append([*r, 0, f"dev{d}", f"b{d}-{g}", d * 86_400_000 + g * 3_600_000 + i * 60_000,
                             "benign", f"C-{d % 3}"])
    for g in range(10):
        for i, r in enumerate(malicious(4)):
            rows.append([*r, 1, f"dev{g % 6}", f"m{g}", g * 7_200_000 + i * 60_000, FAMILIES[g % 2], f"C-{g % 3}"])
    return pd.DataFrame(rows, columns=FEATURES + ["is_malicious", "device_id", "group_id", "window_end_ms",
                                                  "threat_family", "cohort_id"])

def test_compare_reports_all_required_detectors():
    report = compare(benign(600), benign(400), heldout(), bootstrap=30)
    names = set(report["detectors"])
    assert {"rules_only", "kmeans_k4", "kmeans_k8", "kmeans_k12", "isolation_forest"} <= names
    for m in report["detectors"].values():
        assert 0 <= m["average_precision"] <= 1
        assert m["ci95_grouped_bootstrap"]["incident_recall_at_threshold"] is not None
    # On cleanly separated synthetic data every learned detector should find every incident.
    assert report["detectors"]["kmeans_k8"]["incident_recall_at_threshold"] == 1.0
    assert "Not a measurement of real-world protection" in report["limits"]
    # SPEC-001 GR v1.1 §4.2 / §4.5 additions.
    assert report["incumbent"] == "rules_only"
    assert set(report["paired_recall_difference"]) == names - {"rules_only"}
    diff = report["paired_recall_difference"]["kmeans_k8"]
    assert diff["incidents"] == 10 and diff["ci95"][0] <= diff["point"] <= diff["ci95"][1]
    fam = report["detectors"]["kmeans_k8"]["incident_recall_by_family"]
    assert set(fam) == set(FAMILIES) and fam["c2_egress"]["incidents"] == 5
    assert set(report["detectors"]["kmeans_k8"]["by_cohort"]) == {"C-0", "C-1", "C-2"}
    ds = report["data_sufficiency"]
    assert ds["cohorts"] == 3 and ds["benign_endpoint_days"] == 6 and not ds["sufficient"]

def test_paired_recall_difference_is_paired():
    f = pd.DataFrame({"is_malicious": [1, 1, 1, 1, 0], "group_id": ["a", "a", "b", "c", "z"]})
    cand = np.array([True, False, True, False, False])
    inc = np.array([False, True, False, False, False])
    d = paired_recall_difference(f, cand, inc, n=500)
    assert d["incidents"] == 3 and abs(d["point"] - (2 / 3 - 1 / 3)) < 1e-9
    same = paired_recall_difference(f, cand, cand, n=200)
    assert same["ci95"] == [0.0, 0.0]  # identical detectors: no spread in a paired difference

def test_data_sufficiency_needs_cohort_column():
    f = pd.DataFrame({"is_malicious": [0], "device_id": ["d"], "window_end_ms": [0]})
    ds = data_sufficiency(f)
    assert ds["cohorts"] is None and not ds["sufficient"]

def test_alert_episodes_merge_adjacent_windows():
    f = pd.DataFrame({"device_id": ["a"] * 4 + ["b"], "window_end_ms": [0, 60_000, 120_000, 3_600_000, 0]})
    assert alert_episodes(f, np.array([True, True, True, True, True])) == 3

def test_shadow_gate_rejects_short_shadow_and_regressions():
    inc = {"average_precision": .70, "incident_recall_at_threshold": .90}
    good = {"average_precision": .75, "incident_recall_at_threshold": .90}
    shadow = {"days": 21, "endpoints": 25, "false_alert_episodes_per_endpoint_week": .5,
              "drift_out_of_support_fraction": .001, "poisoning_review_passed": True}
    diff = {"point": 0.0, "ci95": [-0.015, 0.02]}
    enough = {"sufficient": True, "reasons": []}
    ok = lambda **kw: decide(inc, kw.pop("cand", good), kw.pop("shadow", shadow), kw.pop("same", True),
                             recall_difference=kw.pop("diff", diff), data_sufficiency=kw.pop("data", enough),
                             changes=kw.pop("changes", ["model_weights"]))
    assert ok()["decision"] == "propose_for_review"
    assert ok(shadow=shadow | {"days": 5})["decision"] == "reject"
    assert ok(shadow=shadow | {"poisoning_review_passed": False})["decision"] == "reject"
    assert ok(same=False)["decision"] == "reject"
    # §4.2: lower 95% bound of the paired recall difference must be >= -2 pp.
    assert ok(diff={"point": 0.0, "ci95": [-0.021, 0.02]})["decision"] == "reject"
    assert ok(diff={"point": -0.01, "ci95": [-0.02, 0.0]})["decision"] == "propose_for_review"
    assert ok(diff=None)["decision"] == "reject"
    # §4.5: three cohorts and 300 benign endpoint-days.
    r = ok(data={"sufficient": False, "reasons": ["2 cohorts < 3"]})
    assert r["decision"] == "reject" and any("2 cohorts" in x for x in r["reasons"])
    assert ok(data=None)["decision"] == "reject"
