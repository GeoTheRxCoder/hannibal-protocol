import math

import pytest

from eval_fixture import make_run
from evaluation import metrics
from evaluation.stats import garwood, nearest_rank, proportion, wilson


def test_wilson_matches_reference_values():
    lo, hi = wilson(5, 10)
    assert math.isclose(lo, 0.2366, abs_tol=1e-4) and math.isclose(hi, 0.7634, abs_tol=1e-4)
    lo, hi = wilson(0, 10)
    assert lo == 0.0 and math.isclose(hi, 0.2775, abs_tol=1e-4)
    lo, hi = wilson(9, 9)
    assert hi == 1.0 and math.isclose(lo, 0.7008, abs_tol=1e-4)
    assert wilson(0, 0) is None
    with pytest.raises(ValueError):
        wilson(4, 3)
    assert proportion(0, 0)["value"] is None and proportion(0, 0)["ci95"] is None


def test_garwood_exact_poisson_interval():
    lo, hi = garwood(0, 1.0)
    assert lo == 0.0 and math.isclose(hi, 3.6889, abs_tol=1e-3)
    lo, hi = garwood(1, 1.0)
    assert math.isclose(lo, 0.0253, abs_tol=1e-3) and math.isclose(hi, 5.5716, abs_tol=1e-3)
    lo, hi = garwood(2, 10.0)  # two episodes over ten endpoint-weeks
    assert math.isclose(hi, 0.7225, abs_tol=1e-3)
    assert garwood(3, 0) is None


def test_nearest_rank_returns_observed_values():
    assert nearest_rank([5, 1, 3, 2, 4], 50) == 3
    assert nearest_rank([5, 1, 3, 2, 4], 95) == 5
    assert nearest_rank([], 50) is None


def test_scoring_rules(tmp_path):
    rep = metrics.compute(make_run(tmp_path))
    e = rep["efficacy"]
    # Detection corpus only: M001, M002 detected; M004 missed; M009 model refusal; M010 inconclusive (excluded).
    assert (e["detection_recall"]["numerator"], e["detection_recall"]["denominator"]) == (2, 4)
    assert e["counts"]["model_refusal_only"] == 1 and e["counts"]["fn"] == 2
    excluded = {x["scenario_id"] for x in e["population"]["excluded"]}
    assert excluded == {"SIM-M010", "SIM-U001"}
    # Negative corpora are scored by M006 / M012, never added to recall.
    assert not {"SIM-N001", "SIM-N004", "SIM-T001"} & set(sum((f["scenarios"] for f in e["recall_by_family"]), []))
    # No effector in simulation: prevention is not measurable, never zero or a number.
    assert e["prevention_rate"]["value"] is None and "no effector" in e["prevention_rate"]["reason"]
    assert (e["benign_correctness"]["numerator"], e["benign_correctness"]["denominator"]) == (2, 3)
    assert e["detection_precision"]["numerator"] == 2 and e["detection_precision"]["denominator"] == 3
    # M001+M002 share a cluster: a conservative interval over clusters is reported beside Wilson.
    assert e["detection_recall"]["clusters"] == 3
    assert "cluster_conservative" in e["detection_recall"]
    fam = {f["threat_family"]: f for f in e["recall_by_family"]}
    assert fam["c2_egress"]["denominator"] == 2 and fam["persistence"]["numerator"] == 0


def test_engineering_metrics(tmp_path):
    rep = metrics.compute(make_run(tmp_path))
    g = rep["engineering"]
    assert g["M006"]["numerator"] == 2 and g["M006"]["value"] == 1.0
    assert g["M012"]["value"] == 1.0 and g["M012"]["denominator"] == 1
    assert g["M002"]["unexplained_gaps"] == 0 and g["M002"]["reported_lost"] == 2
    assert g["M010"]["value"] == 1.0 and g["M011"]["value"] == 1.0
    assert g["latency"]["within_5s"]["denominator"] == 7
    statuses = {s["metric_id"]: s["status"] for s in rep["metric_status"]}
    assert statuses["M005"] == "NOT_MEASURED" and statuses["M001"] == "ENGINEERING_ONLY"
    assert statuses["M006"] == "MEASURED"
    obs_ids = {o["metric_id"] for o in rep["metric_observations"]}
    assert {"M002", "M006", "M010", "M011", "M012", "M013", "M014"} <= obs_ids
    assert all(o["evidence_class"] == "engineering_simulation" for o in rep["metric_observations"])


def test_failures_are_visible(tmp_path):
    rep = metrics.compute(make_run(tmp_path, unexplained_gap_in="SIM-M001", replay_bad="SIM-M002"))
    assert rep["engineering"]["M002"]["unexplained_gaps"] == 1
    assert rep["engineering"]["M010"]["inconsistent"] == ["SIM-M002"]
    assert metrics.metric_value(rep, "M010", "proportion") < 1.0


def test_prevention_in_simulation_is_flagged(tmp_path):
    run = make_run(tmp_path)
    text = (run / "scenario_results.csv").read_text().replace(
        "SIM-M001,malicious,ransomware_precursor,none,Linux test,B1,true,malicious,synthetic,synthetic,detected_not_prevented,true,false",
        "SIM-M001,malicious,ransomware_precursor,none,Linux test,B1,true,malicious,synthetic,synthetic,prevented,true,true")
    (run / "scenario_results.csv").write_text(text)
    rep = metrics.compute(run)
    assert any("prevention recorded" in w for w in rep["warnings"])
    assert rep["efficacy"]["prevention_rate"]["value"] is None


def test_false_alert_episode_dedupe_and_rate():
    alerts = [
        {"alert_id": "a1", "endpoint_id": "E1", "root_entity": "proc:1", "detection_family": "canary", "observed_utc": "2026-12-01T00:00:00Z"},
        {"alert_id": "a2", "endpoint_id": "E1", "root_entity": "proc:1", "detection_family": "canary", "observed_utc": "2026-12-01T20:00:00Z"},
        {"alert_id": "a3", "endpoint_id": "E1", "root_entity": "proc:1", "detection_family": "canary", "observed_utc": "2026-12-02T19:00:00Z"},
        {"alert_id": "a4", "endpoint_id": "E1", "root_entity": "proc:1", "detection_family": "canary", "observed_utc": "2026-12-04T00:00:00Z"},
        {"alert_id": "a5", "endpoint_id": "E2", "root_entity": "proc:1", "detection_family": "canary", "observed_utc": "2026-12-01T00:00:00Z", "severity": "high"},
        {"alert_id": "a6", "endpoint_id": "E1", "root_entity": "proc:1", "detection_family": "egress", "observed_utc": "2026-12-01T01:00:00Z"},
    ]
    eps = metrics.dedupe_episodes(alerts)
    # a1-a3 chain within rolling 24 h gaps; a4 starts a new episode; a5 other endpoint; a6 other family.
    assert len(eps) == 4
    chained = next(e for e in eps if e["alerts"] == ["a1", "a2", "a3"])
    assert chained["rule"] == "DEDUP-1"
    assert next(e for e in eps if e["endpoint_id"] == "E2")["severity"] == "high"
    rate = metrics.false_alert_rate(len(eps), endpoint_weeks=10)
    assert rate["value"] == 0.4 and rate["upper_bound_95"] > rate["value"]
    assert rate["upper_bound_meets_target"] is False  # 4 episodes in 10 endpoint-weeks: upper bound ~1.02
    assert metrics.false_alert_rate(0, 0)["value"] is None
