"""CSVSE (Method Addenda item 22; owner decisions R18–R20). These tests need no dotnet: the
simulator-driven parts (ablation, rollback drill) run in CI through `python -m evaluation csvse`."""
import json

import pytest

from evaluation import REPO_ROOT, csvse

CORPUS = REPO_ROOT / "scenarios" / "corpus-sim-0.1"


def _run(tmp_path, scenarios, corpus_id="corpus-sim-0.1@sha256:" + "a" * 64, ablated=None):
    run = tmp_path / "run"
    (run / "scenarios").mkdir(parents=True)
    (run / "run_manifest.json").write_text(json.dumps({
        "scenario_corpus_id": corpus_id, "ablated_channel": ablated, "source_commit": "abc", "source_dirty": False,
        "test_harness_version": "HannibalSimulator test"}))
    checks = []
    for sid, (outcome, detected, reason, ms) in scenarios.items():
        checks.append({"scenario_id": sid, "outcome": outcome, "hannibal_detected": detected,
                       "baseline_validated": True, "negative_outcome": None, "expectations_met": True,
                       "replay_consistent": True, "ground_truth": "malicious", "latency_ms": ms})
        d = run / "scenarios" / sid
        d.mkdir()
        d.joinpath("evidence.json").write_text(json.dumps({
            "inconclusive_reason": "", "containment_approved_simulated": False,
            "decisions": [{"incident": "INC-0001", "decision_ms": ms, "kind": "Alert", "outcome": "alert",
                           "reason_code": reason}] if reason else [],
            "actions": [], "incidents": [], "sentry_health": {"state": "ok", "last_heartbeat_ms": ms},
            "latency": {"first_detection_ms": ms}, "definition_sha256": "f" * 64,
            "ledger": [{"op": "emit", "channel": "etw-kernel-file", "kind": "file.read", "accepted": True,
                        "code": "ACCEPTED", "event_seq": 1, "harness_event_id": sid + "-e001"}]}))
    (run / "scenario_checks.json").write_text(json.dumps({"scenarios": checks}))
    return run


def test_signature_ignores_timing_but_keeps_decisions(tmp_path):
    a = csvse.decision_signature(_run(tmp_path / "a", {"S1": ("detected_not_prevented", True, "PROTECTED_TARGET", 1000)}))
    b = csvse.decision_signature(_run(tmp_path / "b", {"S1": ("detected_not_prevented", True, "PROTECTED_TARGET", 9999)}))
    assert a["scenarios"] == b["scenarios"]
    s1 = a["scenarios"]["S1"]
    assert s1["decisions"] == [{"incident": "INC-0001", "kind": "Alert", "outcome": "alert", "reason_code": "PROTECTED_TARGET"}]
    assert "latency" not in json.dumps(s1) and "_ms" not in json.dumps(s1)


def test_check_passes_on_same_decisions_and_reports_every_change(tmp_path):
    base_run = _run(tmp_path / "base", {"S1": ("detected_not_prevented", True, "PROTECTED_TARGET", 1),
                                        "S2": ("missed", False, None, 1)})
    baseline = csvse.make_baseline(base_run, tmp_path / "baseline.json")
    same = _run(tmp_path / "same", {"S1": ("detected_not_prevented", True, "PROTECTED_TARGET", 5),
                                    "S2": ("missed", False, None, 5)},
                corpus_id="corpus-sim-0.1@sha256:" + "b" * 64)
    rep = csvse.check_changes(same, baseline)
    assert rep["unchanged"] and rep["scenarios_compared"] == 2
    assert any("digest differs" in n for n in rep["notes"])
    changed = _run(tmp_path / "changed", {"S1": ("detected_not_prevented", True, "REQUIRES_INVESTIGATION", 5),
                                          "S3": ("missed", False, None, 5)})
    rep = csvse.check_changes(changed, baseline)
    assert not rep["unchanged"]
    assert [d["field"] for d in rep["changed"]["S1"]] == ["decisions[0].reason_code"]
    assert rep["missing_from_run"] == ["S2"] and rep["not_in_baseline"] == ["S3"]
    other = _run(tmp_path / "other", {"S1": ("missed", False, None, 1)}, corpus_id="corpus-sim-0.2@sha256:" + "c" * 64)
    with pytest.raises(SystemExit):
        csvse.check_changes(other, baseline)


def test_an_ablation_run_is_never_a_baseline(tmp_path):
    run = _run(tmp_path, {"S1": ("missed", False, None, 1)}, ablated="etw-kernel-file")
    with pytest.raises(SystemExit):
        csvse.make_baseline(run, tmp_path / "b.json")


@pytest.mark.parametrize("corpus_dir", [CORPUS, REPO_ROOT / "scenarios" / "corpus-sim-0.2"], ids=lambda p: p.name)
def test_committed_baseline_covers_the_corpus(corpus_dir):
    corpus = json.loads((corpus_dir / "corpus.json").read_text(encoding="utf-8"))
    ids = {json.loads((corpus_dir / f).read_text(encoding="utf-8"))["scenario_id"] for f in corpus["scenarios"]}
    base = json.loads(csvse.baseline_path(corpus["corpus_id"]).read_text(encoding="utf-8"))
    assert base["format"] == csvse.BASELINE_FORMAT and base["evidence_class"] == "engineering_simulation"
    assert csvse.corpus_name(base["corpus_id"]) == corpus["corpus_id"]
    assert set(base["scenarios"]) == ids
    # The baseline is in the protected scope, so replacing it is a reviewed change.
    from evaluation import protected_scope
    assert protected_scope.scope_of_path(f"evaluation/registry/baselines/{corpus['corpus_id']}.json") == "gate_definitions"
    # Simulation never records prevention, so neither may the baseline.
    assert all(s["outcome"] != "prevented" for s in base["scenarios"].values())


def test_corpus_channels_include_the_process_channel():
    ch = csvse.corpus_channels(CORPUS)
    assert ch[0] == "etw-kernel-process" and "etw-kernel-file" in ch and len(ch) == len(set(ch))


def test_ablation_counts_carry_wilson_intervals():
    c = csvse._count(13, 15)
    assert c["numerator"] == 13 and c["denominator"] == 15 and c["ci_method"] == "wilson"
    assert 0 < c["ci95"][0] < 13 / 15 < c["ci95"][1] <= 1
    assert csvse._count(0, 0)["ci95"] is None


def test_cli_lists_the_csvse_commands():
    from evaluation.cli import main
    with pytest.raises(SystemExit) as e:
        main(["csvse", "--help"])
    assert e.value.code == 0


def test_output_folder_is_cleared_only_if_csvse_made_it(tmp_path):
    keep = tmp_path / "keep"
    keep.mkdir()
    (keep / "notes.txt").write_text("important")
    with pytest.raises(SystemExit, match="refusing to clear"):
        csvse.fresh_output_dir(keep)
    assert (keep / "notes.txt").read_text() == "important"
    made = csvse.fresh_output_dir(tmp_path / "made")
    (made / "old.json").write_text("{}")
    again = csvse.fresh_output_dir(made)
    assert again == made and not (made / "old.json").exists() and (made / csvse.OUTPUT_MARKER).exists()
    assert csvse.fresh_output_dir(tmp_path / "empty-existing").is_absolute()


def test_simulator_gets_absolute_paths_from_any_working_folder(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(csvse, "simulator", lambda args, log, build=False: calls.append(args) or 1)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit, match="reference run failed"):
        csvse.ablate(CORPUS, "rel-out", channels=["etw-kernel-file"], say=lambda s: None)
    with pytest.raises(SystemExit, match="no receipt"):
        csvse.rollback_drill("rel-drill", say=lambda s: None)
    from pathlib import Path
    assert all(Path(a).is_absolute() for a in (calls[0][1], calls[0][2], calls[1][1]))
    assert str(tmp_path) in calls[0][2] and str(tmp_path) in calls[1][1]


def test_flood_entries_carry_their_count_and_single_entries_keep_their_shape(tmp_path):
    run = _run(tmp_path, {"SIM-F001": ("detected_not_prevented", True, "PROTECTED_TARGET", 1.0)},
               corpus_id="corpus-sim-0.2@sha256:" + "a" * 64)
    ev_path = run / "scenarios" / "SIM-F001" / "evidence.json"
    ev = json.loads(ev_path.read_text())
    ev["ledger"] = [{"op": "process", "channel": "c", "kind": "process.start", "accepted": True, "code": "ACCEPTED"},
                    {"op": "flood", "channel": "c", "kind": "net.connect", "accepted": False, "code": "COALESCED",
                     "count": 1504}]
    ev_path.write_text(json.dumps(ev))
    ingest = csvse.decision_signature(run)["scenarios"]["SIM-F001"]["ingest"]
    assert ingest[0] == {"op": "process", "channel": "c", "kind": "process.start", "accepted": True, "code": "ACCEPTED"}
    assert ingest[1]["count"] == 1504



def test_corpus_02_baseline_keeps_every_corpus_01_decision():
    """The 21 scenarios corpus 0.2 copies from 0.1 must decide exactly as in the 0.1 baseline."""
    b01 = json.loads(csvse.baseline_path("corpus-sim-0.1").read_text(encoding="utf-8"))["scenarios"]
    b02 = json.loads(csvse.baseline_path("corpus-sim-0.2").read_text(encoding="utf-8"))["scenarios"]
    assert set(b01) < set(b02)
    assert {sid: b02[sid] for sid in b01} == b01


def test_signature_adds_agent_faults_and_peer_ingest_only_where_used():
    plain = csvse._fabric_entries({"agents": {"faulted": [], "stages": {"Decision": {"state": "healthy"}}}, "peers": None,
                                   "peer_ledger": None})
    assert plain == {}  # corpus-sim-0.1 signatures are unchanged by slice B2
    ev = {"agents": {"faulted": ["ThreatDetection"],
                     "stages": {"ThreatDetection": {"state": "healthy", "restarts": 2, "crashes": 2, "lag": 0}}},
          "peer_ledger": [{"op": "peer_emit", "device": "peer-a", "kind": "net.connect", "accepted": True,
                           "code": "ACCEPTED", "late_reason": None, "order_uncertain": False, "clock_offset_ms": 0}]}
    sig = csvse._fabric_entries(ev)
    assert sig["agent_faults"] == {"ThreatDetection": {"state": "healthy", "restarts": 2, "crashes": 2}}
    assert sig["peer_ingest"][0]["code"] == "ACCEPTED" and "clock_offset_ms" not in sig["peer_ingest"][0]
