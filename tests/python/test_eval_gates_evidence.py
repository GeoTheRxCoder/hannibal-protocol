import json
import sqlite3

import pytest

from eval_fixture import ROOT, make_run, manifest
from evaluation import cli, evidence, gates, metrics, store
from evaluation.validate import validate_corpus, validate_run


def _drafts(run, **kw):
    rep = metrics.compute(run)
    m = json.loads((run / "run_manifest.json").read_text())
    return {d["gate_id"]: d for d in gates.draft_all(rep, m, **kw)}


def test_drafts_never_sign_and_respect_evidence_class(tmp_path):
    run = make_run(tmp_path)
    evidence.seal(run)
    d = _drafts(run)
    assert all(x["record_kind"] == "draft" and x["independent_reviewer"] is None and x["signed_utc"] is None
               for x in d.values())
    g2 = {c["criterion_id"]: c["status"] for c in d["G2"]["criteria"]}
    assert set(g2.values()) == {"MET"}
    assert d["G2"]["status"] == "BLOCKED" and d["G2"]["engineering_criteria_met"]
    assert any("prerequisite G0" in b for b in d["G2"]["blocking"])
    # Native criteria can never be met by engineering simulation evidence.
    assert {c["status"] for c in d["G6"]["criteria"]} == {"EVIDENCE_CLASS_INSUFFICIENT"}
    assert {c["status"] for c in d["G7"]["criteria"]} == {"EVIDENCE_CLASS_INSUFFICIENT"}
    g0 = {c["criterion_id"]: c["status"] for c in d["G0"]["criteria"]}
    assert g0["G0-C2"] == "EVIDENCE_CLASS_INSUFFICIENT" and g0["G0-C1"] == "NOT_EVALUATED"
    assert g0["G0-C3"] == "MET" and g0["G0-C4"] == "MET"


def test_prerequisites_signed_and_native_build(tmp_path):
    run = make_run(tmp_path)
    evidence.seal(run)
    suites = {"source_commit": "a" * 40, "suites": [{"name": "pytest", "status": "passed"}]}
    wb = {"evidence_class": "native_windows_build", "succeeded": True, "windows_edition": "Windows 11 Pro",
          "windows_build": "26100.1", "windows_11_client": True}
    d = _drafts(run, suite_results=suites, windows_build=wb, signed_pass={"G0", "G1"})
    assert d["G2"]["status"] == "PASS"  # proposed only; still a draft
    assert d["G2"]["record_kind"] == "draft"
    assert {c["status"] for c in d["G0"]["criteria"]} == {"MET"}
    # A CI runner on Windows Server compiles the same code, but it is not the Windows 11 target.
    server = wb | {"windows_edition": "Windows Server ServerDatacenter", "windows_11_client": False}
    d_server = _drafts(run, suite_results=suites, windows_build=server, signed_pass={"G0", "G1"})
    c2 = next(c for c in d_server["G0"]["criteria"] if c["criterion_id"] == "G0-C2")
    assert c2["status"] == "NOT_MET" and "Windows 11 client" in c2["detail"]
    failed = {"source_commit": "a" * 40, "suites": [{"name": "pytest", "status": "failed"}]}
    d = _drafts(run, suite_results=failed)
    assert next(c for c in d["G0"]["criteria"] if c["criterion_id"] == "G0-C1")["status"] == "NOT_MET"


def test_manifest_and_flags_checks(tmp_path):
    run = make_run(tmp_path, source_dirty=True,
                   feature_flags={"containment_enabled": True, "firewall_effects_enabled": False,
                                  "quarantine_enabled": False, "cloud_enabled": False})
    d = _drafts(run)  # unsealed, dirty, containment on
    g0 = {c["criterion_id"]: c for c in d["G0"]["criteria"]}
    assert g0["G0-C3"]["status"] == "NOT_MET" and "evidence_manifest_sha256" in g0["G0-C3"]["detail"]
    assert "uncommitted" in g0["G0-C3"]["detail"]
    assert g0["G0-C4"]["status"] == "NOT_MET"


def test_metric_failure_blocks_gate(tmp_path):
    run = make_run(tmp_path, unexplained_gap_in="SIM-B001")
    evidence.seal(run)
    d = _drafts(run, signed_pass={"G0"})
    g1 = {c["criterion_id"]: c["status"] for c in d["G1"]["criteria"]}
    assert g1["G1-C1"] == "NOT_MET"


def test_seal_verify_detects_tampering(tmp_path):
    run = make_run(tmp_path)
    digest = evidence.seal(run)
    m = json.loads((run / "run_manifest.json").read_text())
    assert m["evidence_manifest_sha256"] == digest
    assert evidence.verify(run)["ok"]
    (run / "derived").mkdir()
    (run / "derived" / "x.json").write_text("{}")  # derived outputs are outside the sealed set
    assert evidence.verify(run)["ok"]
    (run / "scenarios" / "SIM-M001" / "evidence.json").write_text("{}")
    (run / "extra.log").write_text("late")
    problems = evidence.verify(run)["problems"]
    assert any("changed: scenarios/SIM-M001/evidence.json" in p for p in problems)
    assert any("added after sealing: extra.log" in p for p in problems)


def test_bundle(tmp_path):
    run = make_run(tmp_path)
    evidence.seal(run)
    cli.finalize(run, import_db=False)
    d = json.loads((run / "derived" / "gate_drafts.json").read_text())
    g2 = next(x for x in d if x["gate_id"] == "G2")
    dest = evidence.bundle(run, "G2", g2, "# draft", store=tmp_path / "store")
    index = json.loads((dest / "bundle_index.json").read_text())
    assert dest == tmp_path / "store" / "G2" / "fixture-run"
    assert "run_manifest.json" in index["files"] and "gate_draft.md" in index["files"]
    assert "Still to be added" in (dest / "README.txt").read_text()


def test_store_constraints(tmp_path):
    run = make_run(tmp_path)
    evidence.seal(run)
    cli.finalize(run, import_db=True)
    db = store.connect(tmp_path / "evaluation.db")
    assert db.execute("SELECT count(*) FROM scenario_results").fetchone()[0] == 12
    assert db.execute("SELECT count(*) FROM gate_decisions WHERE record_kind='draft'").fetchone()[0] == 9
    # Prevention cannot be stored for an engineering simulation run.
    with pytest.raises(sqlite3.IntegrityError, match="prevention"):
        db.execute("UPDATE scenario_results SET outcome='prevented', hannibal_prevented=1 WHERE scenario_id='SIM-M001'")
    # Outcome consistency is enforced.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("UPDATE scenario_results SET hannibal_detected=1 WHERE scenario_id='SIM-M004'")
    # Signed records need two different approvers and a sealed digest, and are append-only.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""INSERT INTO gate_decisions(decision_id, gate_id, record_kind, status, evidence_manifest_sha256,
                      independent_reviewer, product_owner, signed_utc, release_scope, record_json, created_utc)
                      VALUES ('s1','G2','signed','PASS',?, 'same','same','2026-12-01T00:00:00Z','x','{}','now')""",
                   ("e" * 64,))
    db.execute("""INSERT INTO gate_decisions(decision_id, gate_id, record_kind, status, evidence_manifest_sha256,
                  independent_reviewer, product_owner, signed_utc, release_scope, record_json, created_utc)
                  VALUES ('s2','G0','signed','PASS',?, 'reviewer-1','owner-1','2026-12-01T00:00:00Z',
                  'monitoring build only','{}','now')""", ("e" * 64,))
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("DELETE FROM gate_decisions WHERE decision_id='s2'")
    db.commit()
    assert gates.signed_passes(store.signed_decisions(db)) == {"G0"}
    db.close()
    # Re-import keeps signed decisions; a new finalize sees G0 as signed.
    cli.finalize(run, import_db=True)
    drafts = json.loads((run / "derived" / "gate_drafts.json").read_text())
    g1 = next(x for x in drafts if x["gate_id"] == "G1")
    assert not any("prerequisite G0" in b for b in g1["blocking"])


def test_schemas(tmp_path):
    run = make_run(tmp_path)
    evidence.seal(run)
    cli.finalize(run, import_db=False)
    assert validate_run(run) == []
    assert validate_corpus(ROOT / "scenarios" / "corpus-sim-0.1") == []
    # An inconsistent row is caught: 'missed' with a detection.
    csv_path = run / "scenario_results.csv"
    csv_path.write_text(csv_path.read_text().replace(
        "malicious,synthetic,synthetic,missed,false", "malicious,synthetic,synthetic,missed,true"))
    assert any("SIM-M004" in p for p in validate_run(run))


def test_cli_new_run_and_compute(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HANNIBAL_RUNS_DIR", str(tmp_path))
    assert cli.main(["new-run", "vm-pilot-1", "--evidence-class", "native_windows_vm"]) == 0
    m = json.loads((tmp_path / "vm-pilot-1" / "run_manifest.json").read_text())
    assert m["evidence_class"] == "native_windows_vm" and m["run_id"] == "vm-pilot-1"
    with pytest.raises(SystemExit):
        cli.main(["new-run", "../escape", "--evidence-class", "native_windows_vm"])
    make_run(tmp_path, run_id="cli-run")
    assert cli.main(["seal", "cli-run"]) == 0
    assert cli.main(["compute", "cli-run"]) == 0
    assert cli.main(["validate", "cli-run"]) == 0
    assert cli.main(["gate-draft", "cli-run", "--gate", "G2"]) == 0
    out = capsys.readouterr().out
    assert "G2" in out and "BLOCKED" in out
    assert (tmp_path / "evaluation.db").exists()
    assert "engineering_simulation" in (tmp_path / "cli-run" / "derived" / "report.md").read_text()


def test_gate_registry_doc_is_generated_from_the_registry():
    from evaluation import registry_doc
    assert registry_doc.DOC_PATH.read_text(encoding="utf-8") == registry_doc.render(), \
        "docs/GATE_REGISTRY.md is stale: run `python -m evaluation registry-doc`"


def test_gate_outcome_terms_state_the_release_equivalence():
    from evaluation import registry_doc
    reg = gates.load_registry()
    eq = reg["decision_value_equivalents"]
    assert eq["GO"] == "PASS" and eq["NO_GO"] == "BLOCKED"
    assert set(eq[k] for k in ("GO", "NO_GO", "CONDITIONAL_GO_WITH_REDUCED_SCOPE")) <= set(reg["decision_values"])
    text = registry_doc.render()
    assert "`PASS` corresponds to `GO`" in text and "`BLOCKED` corresponds to `NO_GO`" in text
