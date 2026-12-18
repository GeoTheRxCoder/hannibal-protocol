"""Scenario corpora (owner decisions v4: corpus 0.2 is corpus 0.1 unchanged plus event-fabric scenarios)."""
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


def test_corpus_02_adds_only_event_fabric_scenarios_and_is_a_draft():
    i01, i02 = _index(C01), _index(C02)
    added = i02["scenarios"][len(i01["scenarios"]):]
    assert added, "corpus 0.2 adds scenarios"
    for name in added:
        assert json.loads((C02 / name).read_text(encoding="utf-8"))["category"] == "event_fabric", name
    assert i02["corpus_id"] == "corpus-sim-0.2" and i02["status"].startswith("draft")
    assert sorted(p.name for p in C02.glob("SIM-*.json")) == sorted(i02["scenarios"])


def test_both_corpora_validate():
    assert validate_corpus(C01) == []
    assert validate_corpus(C02) == []


def test_default_runs_stay_on_corpus_01():
    from evaluation import orchestrate
    assert orchestrate.DEFAULT_CORPUS == C01
