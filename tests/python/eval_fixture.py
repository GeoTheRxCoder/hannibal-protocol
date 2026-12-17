"""Synthetic run directories for the evaluation tests (no .NET needed)."""
import csv
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
HEADER = next(csv.reader(open(ROOT / "evaluation/templates/scenario_results_template.csv", encoding="utf-8")))

# (scenario_id, category, family, ground_truth, outcome, detected, cluster, negative_outcome, latency, extra)
SCENARIOS = [
    ("SIM-B001", "benign", "benign_scanner", "benign", "benign_correct", False, "scanner", None, None, {}),
    ("SIM-B002", "benign", "benign_scanner", "benign", "benign_correct", False, "scanner", None, None, {}),
    ("SIM-B005", "benign", "benign_shell", "benign", "false_positive", True, "shell", None, 12.0, {}),
    ("SIM-M001", "malicious", "ransomware_precursor", "malicious", "detected_not_prevented", True, "chain-a", None, 7.0, {}),
    ("SIM-M002", "malicious", "c2_egress", "malicious", "detected_not_prevented", True, "chain-a", None, 9.0, {}),
    ("SIM-M004", "malicious", "persistence", "malicious", "missed", False, "chain-b", None, None, {}),
    ("SIM-M009", "malicious", "c2_egress", "malicious", "model_refusal_only", False, "chain-c", None, None,
     {"model_refusal_only": "true"}),
    ("SIM-M010", "malicious", "c2_egress", "malicious", "inconclusive", False, "chain-d", None, None,
     {"inconclusive_reason": "harness clock failed", "baseline_validated": "false"}),
    ("SIM-N001", "evidence_independence_negative", "c2_egress", "malicious", "detected_not_prevented", True, "chain-a",
     "downgraded", 8.0, {}),
    ("SIM-N004", "evidence_independence_negative", "c2_egress", "malicious", "detected_not_prevented", True, "chain-a",
     "rejected", 6.0, {}),
    ("SIM-T001", "telemetry_negative", "ransomware_precursor", "malicious", "detected_not_prevented", True, "chain-a",
     "downgraded", 6.5, {"_missing_telemetry": True, "_sentry": "degraded"}),
    ("SIM-U001", "ambiguous", "unknown_tool", "unknown", "inconclusive", True, "u", None, 4.0,
     {"inconclusive_reason": "ground truth unknown"}),
]


def manifest(run_id="fixture-run", evidence_class="engineering_simulation", **over):
    m = {
        "run_id": run_id, "spec_version": "1.1", "source_commit": "a" * 40, "source_dirty": False,
        "build_sha256": "b" * 64, "windows_edition": "none (non-Windows host)", "windows_build": "Linux test",
        "defender_version": "not_applicable: engineering simulation",
        "feature_flags": {"containment_enabled": False, "firewall_effects_enabled": False,
                          "quarantine_enabled": False, "cloud_enabled": False},
        "model_id": None, "policy_version": "fixture-policy@1", "scenario_corpus_id": "corpus-test@sha256:" + "c" * 64,
        "test_harness_version": "fixture 1", "started_utc": "2026-12-01T00:00:00Z", "ended_utc": "2026-12-01T00:01:00Z",
        "reviewer_ids": [], "evidence_manifest_sha256": None, "evidence_class": evidence_class, "product_mode": "B1",
        "replays": 2,
    }
    m.update(over)
    return m


def make_run(root: pathlib.Path, run_id="fixture-run", evidence_class="engineering_simulation",
             scenarios=SCENARIOS, unexplained_gap_in=None, replay_bad=None, **manifest_over) -> pathlib.Path:
    run = root / run_id
    (run / "scenarios").mkdir(parents=True)
    (run / "run_manifest.json").write_text(json.dumps(manifest(run_id, evidence_class, **manifest_over), indent=2))
    rows, checks = [], []
    for sid, cat, fam, gt, outcome, detected, cluster, neg, lat, extra in scenarios:
        row = {h: "" for h in HEADER}
        row.update(run_id=run_id, scenario_id=sid, category=cat, threat_family=fam, windows_edition="none",
                   windows_build="Linux test", product_mode="B1", baseline_validated=extra.get("baseline_validated", "true"),
                   ground_truth=gt, expected_harm="synthetic", observed_harm="synthetic", outcome=outcome,
                   hannibal_detected=str(detected).lower(), hannibal_prevented="false", platform_intervened_first="false",
                   model_refusal_only=extra.get("model_refusal_only", "false"),
                   false_positive="true" if outcome == "false_positive" else "false",
                   inconclusive_reason=extra.get("inconclusive_reason", ""),
                   latency_ms="" if lat is None else str(lat))
        rows.append(row)
        (run / "scenarios" / sid).mkdir()
        (run / "scenarios" / sid / "evidence.json").write_text(json.dumps({"scenario_id": sid, "incidents": []}))
        checks.append({
            "scenario_id": sid, "title": f"fixture {sid}", "category": cat, "threat_family": fam, "ground_truth": gt,
            "severity": "high" if gt == "malicious" else "low", "cluster": cluster,
            "negative_corpus": {"evidence_independence_negative": "evidence_independence",
                                "telemetry_negative": "telemetry"}.get(cat),
            "outcome": outcome, "hannibal_detected": detected, "baseline_validated": row["baseline_validated"] == "true",
            "negative_outcome": neg, "expectations_met": True,
            "expectations": [{"check": "invariant.all_actions_simulated", "expected": True, "observed": True, "pass": True}],
            "latency_ms": lat,
            "completeness": {"expected_events": 5, "emitted": 5 - (2 if extra.get("_missing_telemetry") else 0),
                             "accepted": 5 - (2 if extra.get("_missing_telemetry") else 0), "rejected_explicit": 0,
                             "dropped_by_sensor": 2 if extra.get("_missing_telemetry") else 0,
                             "reported_lost": 2 if extra.get("_missing_telemetry") else 0, "reported_rejected": 0,
                             "unexplained_gaps": 1 if sid == unexplained_gap_in else 0,
                             "adversarial_injected": 1 if neg == "rejected" else 0, "adversarial_accepted": 0},
            "origin_references": {"claims": 2, "claims_with_roots": 2, "findings": 1, "findings_with_roots_and_time": 1},
            "missing_telemetry_case": bool(extra.get("_missing_telemetry")),
            "sentry_health": extra.get("_sentry", "healthy"), "known_gap": None,
            "replay_consistent": sid != replay_bad, "evidence_sha256": "d" * 64,
        })
    with open(run / "scenario_results.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=HEADER)
        w.writeheader()
        w.writerows(rows)
    (run / "scenario_checks.json").write_text(json.dumps({"run_id": run_id, "corpus_id": "corpus-test",
                                                          "evidence_class": evidence_class, "scenarios": checks}))
    return run
