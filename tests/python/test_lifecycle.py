import json

from kg.build_attack_kg import build
from kg.lifecycle import HYPOTHESIS_LABEL, Knowledge, evaluate, incident_view, write_run_lifecycle

ORDER = ["initial-access", "execution", "persistence", "stealth", "discovery", "command-and-control",
         "exfiltration", "impact"]
TECH = {"T1566": "initial-access", "T1059": "execution", "T1547.001": "persistence", "T1027": "stealth",
        "T1083": "discovery", "T1071": "command-and-control", "T1041": "exfiltration", "T1486": "impact"}


def ext(eid):
    return [{"source_name": "mitre-attack", "external_id": eid}]


def bundle(groups):
    objs = [{"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "20.1"}]
    for i, t in enumerate(ORDER):
        objs.append({"type": "x-mitre-tactic", "id": f"x-mitre-tactic--{t}", "name": t.replace("-", " ").title(),
                     "x_mitre_shortname": t, "external_references": ext(f"TA9{i:03d}")})
    objs.append({"type": "x-mitre-matrix", "id": "x-mitre-matrix--e", "name": "Enterprise ATT&CK",
                 "tactic_refs": [f"x-mitre-tactic--{t}" for t in ORDER]})
    for tid, tac in TECH.items():
        phases = [{"kill_chain_name": "mitre-attack", "phase_name": tac}]
        if tid == "T1547.001":
            phases.append({"kill_chain_name": "mitre-attack", "phase_name": "execution"})
        objs.append({"type": "attack-pattern", "id": f"attack-pattern--{tid}", "name": tid,
                     "kill_chain_phases": phases, "external_references": ext(tid)})
    for i, techs in enumerate(groups):
        gid = f"intrusion-set--g{i}"
        objs.append({"type": "intrusion-set", "id": gid, "name": f"Group {i}", "external_references": ext(f"G{i:04d}")})
        for tid in techs:
            objs.append({"type": "relationship", "id": f"relationship--{i}-{tid}", "relationship_type": "uses",
                         "source_ref": gid, "target_ref": f"attack-pattern--{tid}"})
    return {"type": "bundle", "objects": objs}


GROUPS = ([["T1566", "T1059", "T1083", "T1071", "T1041"]] * 12 + [["T1566", "T1059", "T1083", "T1486"]] * 8
          + [["T1566", "T1027", "T1071"]] * 10)
RULES = {"rules": {"R-CANARY": {"attack": ["T1486", "T1083"]}, "R-LINEAGE-EGRESS": {"attack": ["T1071"]},
                   "R-GRAPH-PATH": {"attack": []}}}


def knowledge(tmp_path):
    db = tmp_path / "kg.db"
    stats = build(bundle(GROUPS), {"rules": {}}, str(db))
    assert stats["tactics"] == len(ORDER)
    return Knowledge.from_kg(db), db


def test_tactic_order_comes_from_the_matrix(tmp_path):
    k, _ = knowledge(tmp_path)
    assert k.order == ORDER  # includes 'stealth' (ATT&CK v20), read from the data
    assert len(k.groups) == len(GROUPS)
    assert k.technique_tactics["T1547.001"] == ["persistence", "execution"]


def test_ambiguous_finding_places_incident_at_its_earliest_stage(tmp_path):
    k, _ = knowledge(tmp_path)
    groups = [g["tactics"] for g in k.groups.values()]
    # A decoy touch is Discovery or Impact: the incident is at Discovery and Impact stays a possible next step.
    r = k.rank_next([{"discovery", "impact"}], groups)
    assert r["stage"] == "discovery"
    nxt = {c["tactic"]: c["share"] for c in r["candidates"]}
    assert set(nxt) == {"command-and-control", "impact"}
    assert abs(nxt["command-and-control"] - 12 / 20) < 1e-9 and abs(nxt["impact"] - 8 / 20) < 1e-9
    assert r["matched_groups"] == 20  # groups without discovery or impact are not consistent
    # Adding C2 narrows the consistent groups and moves the stage.
    r = k.rank_next([{"discovery", "impact"}, {"command-and-control"}], groups)
    assert r["stage"] == "command-and-control" and r["matched_groups"] == 12
    assert [c["tactic"] for c in r["candidates"]] == ["exfiltration"]
    assert {c["tactic"] for c in r["possibly_missed_earlier"]} == {"initial-access", "execution"}


def test_evaluation_reports_baselines(tmp_path):
    k, _ = knowledge(tmp_path)
    ev = evaluate(k)
    assert set(ev["methods"]) == {"cti_next_tactic", "popularity", "killchain_next"}
    assert ev["train_groups"] + sum(1 for sid in k.groups if int(__import__("hashlib").sha256(sid.encode()).hexdigest(), 16) % 5 == 0) == len(GROUPS)
    for m in ev["methods"].values():
        if ev["cases"]:
            assert 0 <= m["hit@1"] <= m["hit@3"] <= 1
    assert "not observed intrusion timelines" in ev["limits"]


def test_incident_view_is_a_labelled_hypothesis(tmp_path):
    k, db = knowledge(tmp_path)
    ev = {"incidents": [{"incident": "INC-1", "status": "investigating", "timeline": [
        {"rule": "R-GRAPH-PATH", "observed_ms": 1, "capture_channel": "derived-graph"},
        {"rule": "R-LINEAGE-EGRESS", "observed_ms": 3, "capture_channel": "etw-kernel-network"},
        {"rule": "R-CANARY", "observed_ms": 2, "capture_channel": "etw-kernel-file"}]}]}
    view = incident_view(ev, k, RULES)[0]
    assert [s["rule"] for s in view["timeline"]] == ["R-GRAPH-PATH", "R-CANARY", "R-LINEAGE-EGRESS"]
    assert view["timeline"][0]["attribution"] == "no technique attribution"
    h = view["hypothesis"]
    assert h["label"] == HYPOTHESIS_LABEL and "never an input to policy" in h["label"]
    assert h["stage"] == "command-and-control"
    # Without a knowledge graph the fallback still gives an ordered, labelled view.
    fb = incident_view(ev, Knowledge.fallback(), RULES)[0]
    assert fb["hypothesis"]["method"].startswith("matrix order only")
    assert [c["tactic"] for c in fb["hypothesis"]["candidates"]] == ["exfiltration", "impact"]


def test_write_run_lifecycle(tmp_path):
    _, db = knowledge(tmp_path)
    run = tmp_path / "run"
    (run / "scenarios" / "SIM-X").mkdir(parents=True)
    (run / "scenarios" / "SIM-X" / "evidence.json").write_text(json.dumps({
        "scenario_id": "SIM-X", "title": "x",
        "incidents": [{"incident": "INC-1", "timeline": [{"rule": "R-CANARY", "observed_ms": 1}]}]}))
    assert "1 incident timelines" in write_run_lifecycle(run, db)
    out = json.loads((run / "derived" / "lifecycle.json").read_text())
    assert out["authority"] == "none (display only)"
    assert out["scenarios"][0]["incidents"][0]["observed_tactics"] == ["discovery", "impact"]
    assert out["evaluation"]["knowledge"].startswith("ATT&CK knowledge graph")
