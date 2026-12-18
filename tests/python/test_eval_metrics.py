import json
import math

import pytest

from eval_fixture import SCENARIOS, make_run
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


def test_event_fabric_scenarios_are_excluded_and_scored_by_m015_m016(tmp_path):
    fabric = [("SIM-F001", "event_fabric", "ransomware_precursor", "malicious", "detected_not_prevented", True,
               "fabric", None, 900.0, {}),
              ("SIM-F003", "event_fabric", "benign_retry_storm", "benign", "false_positive", True, "fabric", None, 50.0, {})]
    run = make_run(tmp_path, scenarios=SCENARIOS + fabric)
    checks = json.loads((run / "scenario_checks.json").read_text())
    for s in checks["scenarios"]:
        s["intake"] = {"p0_sent": 3, "p0_recorded": 3, "p0_dropped": 0, "alert_silently_discarded": 0,
                       "coalesced": 10 if s["scenario_id"] == "SIM-F001" else 0, "sampled_out": 0,
                       "rejected_overload": 2 if s["scenario_id"] == "SIM-F003" else 0, "over_budget": 0,
                       "p0_merged_records": 0, "contract_probes": 0, "contract_probes_accepted": 0,
                       "journal_envelopes": 5, "journal_envelopes_failing_contract": 0}
    (run / "scenario_checks.json").write_text(json.dumps(checks))
    rep = metrics.compute(run)
    e, g = rep["efficacy"], rep["engineering"]
    excluded = {x["scenario_id"]: x["reason"] for x in e["population"]["excluded"]}
    assert {"SIM-F001", "SIM-F003"} <= set(excluded) and "event-fabric" in excluded["SIM-F001"]
    # Detection and benign rates are exactly those of the corpus without the event-fabric scenarios.
    base = metrics.compute(make_run(tmp_path / "base"))["efficacy"]
    for k in ("detection_recall", "benign_correctness", "false_positive_rate_benign"):
        assert (e[k]["numerator"], e[k]["denominator"]) == (base[k]["numerator"], base[k]["denominator"])
    assert g["latency"]["excluded_event_fabric"] == 2 and 900.0 not in (g["latency"]["p95_ms"], g["latency"]["max_ms"])
    assert g["M015"]["value"] == 0 and g["M015"]["coalesced"] == 10 and g["M015"]["rejected_overload"] == 2
    assert g["M015"]["scenarios_under_load"] == ["SIM-F001", "SIM-F003"]
    assert g["M016"]["value"] == 0 and g["M016"]["journal_envelopes"] == 5 * len(checks["scenarios"])
    statuses = {s["metric_id"]: s["status"] for s in rep["metric_status"]}
    assert statuses["M015"] == "ENGINEERING_ONLY" and statuses["M016"] == "MEASURED"
    assert {"M015", "M016"} <= {o["metric_id"] for o in rep["metric_observations"]}


def test_m015_counts_a_dropped_p0_or_silent_alert(tmp_path):
    run = make_run(tmp_path)
    checks = json.loads((run / "scenario_checks.json").read_text())
    checks["scenarios"][0]["intake"] = {"p0_sent": 5, "p0_recorded": 4, "p0_dropped": 1, "alert_silently_discarded": 2}
    (run / "scenario_checks.json").write_text(json.dumps(checks))
    g = metrics.compute(run)["engineering"]
    assert g["M015"]["value"] == 3 and g["M015"]["p0_dropped"] == 1


def test_m002_counts_overload_outcomes_as_accounted(tmp_path):
    run = make_run(tmp_path)
    checks = json.loads((run / "scenario_checks.json").read_text())
    c = checks["scenarios"][0]["completeness"]
    c.update(expected_events=c["expected_events"] + 6, emitted=c["emitted"] + 6, coalesced=3, sampled_out=2,
             rejected_overload=1)
    (run / "scenario_checks.json").write_text(json.dumps(checks))
    m002 = metrics.compute(run)["engineering"]["M002"]
    assert m002["coalesced"] == 3 and m002["received"] == m002["expected_events"] - m002["missing"]



def test_m017_m018_score_agent_faults_and_peer_devices(tmp_path):
    run = make_run(tmp_path)
    checks = json.loads((run / "scenario_checks.json").read_text())
    clean = {"faulted": [], "restarts": 0, "crashes": 0, "quarantined": 0, "decisions_outside_stage": 0,
             "requests_outside_stage": 0, "entries_skipped": 0, "peak_lag_unfaulted": 0}
    for s in checks["scenarios"]:
        s["agents"] = dict(clean)
    checks["scenarios"][0]["agents"] = {**clean, "faulted": ["ThreatDetection"], "restarts": 2, "crashes": 2,
                                        "peak_lag_unfaulted": 0}
    checks["scenarios"][1]["peers"] = {"sent": 9, "accepted": 6, "late": 2, "late_delayed": 0, "late_out_of_sequence": 2,
                                       "order_uncertain": 1, "duplicates_refused": 1, "refused": 3,
                                       "adversarial_sent": 3, "adversarial_accepted": 0, "gaps_reconciled": 1,
                                       "gaps_unreconciled": 1, "gaps_open": 0, "gaps_overdue_open": 0, "in_journal": 0,
                                       "record_only_identical": True}
    (run / "scenario_checks.json").write_text(json.dumps(checks))
    rep = metrics.compute(run)
    g = rep["engineering"]
    assert g["M017"]["value"] == 0 and g["M017"]["restarts"] == 2
    assert g["M017"]["fault_scenarios"] == [checks["scenarios"][0]["scenario_id"]]
    assert g["M018"]["value"] == 0 and g["M018"]["late"] == 2 and g["M018"]["order_uncertain"] == 1
    statuses = {s["metric_id"]: s["status"] for s in rep["metric_status"]}
    assert statuses["M017"] == "ENGINEERING_ONLY" and statuses["M018"] == "ENGINEERING_ONLY"
    assert {"M017", "M018"} <= {o["metric_id"] for o in rep["metric_observations"]}

    # Any decision outside the decision stage, skipped entry, accepted forgery, journaled peer event,
    # decision change or overdue gap counts against the rule.
    checks["scenarios"][0]["agents"].update(decisions_outside_stage=1, entries_skipped=2)
    checks["scenarios"][1]["peers"].update(adversarial_accepted=1, in_journal=1, gaps_overdue_open=1,
                                           record_only_identical=False)
    (run / "scenario_checks.json").write_text(json.dumps(checks))
    g = metrics.compute(run)["engineering"]
    assert g["M017"]["value"] == 3
    assert g["M018"]["value"] == 4 and g["M018"]["record_only_failures"] == [checks["scenarios"][1]["scenario_id"]]


def test_m018_is_not_measured_without_peer_scenarios(tmp_path):
    rep = metrics.compute(make_run(tmp_path))
    statuses = {s["metric_id"]: s for s in rep["metric_status"]}
    assert statuses["M018"]["status"] == "NOT_MEASURED" and statuses["M018"]["provisional"] is True
    assert rep["engineering"]["M017"]["value"] == 0  # no agent evidence: nothing counted against the rule
