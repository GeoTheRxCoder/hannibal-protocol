"""Scenario corpora (owner decisions v4: corpus 0.2 is corpus 0.1 unchanged plus event-fabric scenarios;
frozen when slice B ended)."""
import json

from evaluation import REPO_ROOT
from evaluation.validate import validate_corpus

C01 = REPO_ROOT / "scenarios" / "corpus-sim-0.1"
C02 = REPO_ROOT / "scenarios" / "corpus-sim-0.2"


def _index(corpus):
    return json.loads((corpus / "corpus.json").read_text(encoding="utf-8"))


def test_corpus_02_holds_every_corpus_01_scenario_byte_for_byte():
    i01, i02 = _index(C01), _index(C02)
    assert i02["scenarios"][:len(i01["scenarios"])] == i01["scenarios"]
    for name in i01["scenarios"]:
        assert (C02 / name).read_bytes() == (C01 / name).read_bytes(), f"{name} differs from corpus-sim-0.1"
    assert i02["derived_from"] == {"corpus_id": "corpus-sim-0.1", "scenarios_copied_unchanged": len(i01["scenarios"])}


def test_corpus_02_adds_only_event_fabric_scenarios_and_is_frozen():
    i01, i02 = _index(C01), _index(C02)
    added = i02["scenarios"][len(i01["scenarios"]):]
    assert added, "corpus 0.2 adds scenarios"
    for name in added:
        assert json.loads((C02 / name).read_text(encoding="utf-8"))["category"] == "event_fabric", name
    assert i02["corpus_id"] == "corpus-sim-0.2" and i02["status"].startswith("frozen")
    assert [n for n in added] == [f"SIM-F{i:03d}.json" for i in range(1, 12)]
    assert sorted(p.name for p in C02.glob("SIM-*.json")) == sorted(i02["scenarios"])


def test_both_corpora_validate():
    assert validate_corpus(C01) == []
    assert validate_corpus(C02) == []


def test_default_runs_stay_on_corpus_01():
    from evaluation import orchestrate
    assert orchestrate.DEFAULT_CORPUS == C01


def test_corpus_02_baseline_keeps_every_corpus_01_decision():
    """The 21 shared scenarios have the same expected decisions in both committed baselines."""
    from evaluation import csvse
    b01 = json.loads(csvse.baseline_path("corpus-sim-0.1").read_text(encoding="utf-8"))["scenarios"]
    b02 = json.loads(csvse.baseline_path("corpus-sim-0.2").read_text(encoding="utf-8"))["scenarios"]
    assert set(b01) < set(b02)
    for sid, sig in b01.items():
        assert b02[sid] == sig, f"{sid} decides differently in corpus-sim-0.2"


def test_fabric_scenarios_cover_agent_faults_and_peer_devices():
    ops = {}
    for name in _index(C02)["scenarios"]:
        d = json.loads((C02 / name).read_text(encoding="utf-8"))
        ops[d["scenario_id"]] = {s["op"] for s in d["steps"]}
        faults = {(s["stage"], s["mode"]) for s in d["steps"] if s["op"] == "agent_fault"}
        if faults:
            assert d["category"] == "event_fabric"
            ops[d["scenario_id"]] |= {f"{st}:{m}" for st, m in faults}
    every = set().union(*ops.values())
    for needed in ("TacticalML:slow", "ThreatDetection:crash", "Decision:stall", "peers", "peer_offline",
                   "peer_online", "peer_replay", "peer_forge"):
        assert needed in every, needed
    # Corpus 0.1 is frozen and has none of the slice B2 steps.
    for name in _index(C01)["scenarios"]:
        steps = json.loads((C01 / name).read_text(encoding="utf-8"))["steps"]
        assert not any(s["op"] == "agent_fault" or s["op"].startswith("peer") for s in steps), name
