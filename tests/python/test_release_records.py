"""Governed promotion records (db/eval_002.sql; Method Addenda item 1, owner decision R16)."""
import sqlite3

import pytest

from evaluation import store

H1, H2, H3 = "1" * 64, "2" * 64, "3" * 64
SIM = "engineering_simulation"


def _db(tmp_path):
    return store.connect(tmp_path / "evaluation.db")


def _release(db, rid, h, prev=None, kinds=("model_weights",), stage="research_candidate", evidence=SIM):
    return store.record_release(db, release_id=rid, candidate_id="cand-" + rid, artifact_type="model",
                                version=rid, artifact_hash=h, signature="sig", evidence_class=evidence,
                                change_kinds=list(kinds), stage=stage, previous_release_id=prev)


def _pass(db, rid, gate, evidence=SIM, reviewer=None, result="PASS"):
    store.record_gate_result(db, gate_result_id=f"{rid}-{gate}-{result}", release_id=rid, gate_name=gate,
                             result=result, metrics={"note": "test"}, evidence_class=evidence,
                             reviewer_id=reviewer)


def test_both_migrations_apply_and_reconnect_is_idempotent(tmp_path):
    db = _db(tmp_path)
    assert store.schema_versions(db) == [1, 2]
    db.close()
    assert store.schema_versions(_db(tmp_path)) == [1, 2]


def test_promotion_moves_one_stage_at_a_time_after_a_pass(tmp_path):
    db = _db(tmp_path)
    _release(db, "r1", H1)
    with pytest.raises(sqlite3.IntegrityError, match="one stage"):
        store.promote(db, "r1", "shadow")
    store.promote(db, "r1", "offline_evaluation")
    with pytest.raises(sqlite3.IntegrityError, match="PASS as the latest result"):
        store.promote(db, "r1", "shadow")
    _pass(db, "r1", "offline_evaluation", result="BLOCKED")
    with pytest.raises(sqlite3.IntegrityError, match="PASS as the latest result"):
        store.promote(db, "r1", "shadow")
    _pass(db, "r1", "offline_evaluation")
    store.promote(db, "r1", "shadow")
    with pytest.raises(sqlite3.IntegrityError, match="one stage"):
        store.promote(db, "r1", "offline_evaluation")  # no demotion: a failed release is rolled back
    with pytest.raises(sqlite3.IntegrityError):
        store.promote(db, "missing", "offline_evaluation")


def test_a_release_cannot_be_recorded_at_a_late_stage(tmp_path):
    db = _db(tmp_path)
    for stage in ("shadow", "controlled_pilot", "production"):
        with pytest.raises(sqlite3.IntegrityError):
            _release(db, "late-" + stage, H1, stage=stage)


def test_pilot_and_production_need_a_person_and_native_endpoint_evidence(tmp_path):
    db = _db(tmp_path)
    _release(db, "r1", H1, stage="offline_evaluation")
    _pass(db, "r1", "offline_evaluation")
    store.promote(db, "r1", "shadow")
    _pass(db, "r1", "shadow")
    # Simulation evidence never reaches a pilot, with or without an approval id.
    with pytest.raises(sqlite3.IntegrityError):
        store.promote(db, "r1", "controlled_pilot")
    with pytest.raises(sqlite3.IntegrityError):
        store.promote(db, "r1", "controlled_pilot", approval_id="approval-1")
    # Pilot and production gate results need a named reviewer and native endpoint evidence.
    with pytest.raises(sqlite3.IntegrityError):
        _pass(db, "r1", "controlled_pilot")
    with pytest.raises(sqlite3.IntegrityError):
        _pass(db, "r1", "controlled_pilot", evidence="native_windows_build", reviewer="reviewer-1")
    with pytest.raises(sqlite3.IntegrityError):
        _pass(db, "r1", "production", evidence="native_windows_vm", reviewer="")
    # A native VM release with a human approval can be piloted; production needs both gates.
    _release(db, "r2", H2, stage="offline_evaluation", evidence="native_windows_vm")
    _pass(db, "r2", "offline_evaluation")
    store.promote(db, "r2", "shadow")
    _pass(db, "r2", "shadow")
    with pytest.raises(sqlite3.IntegrityError):
        store.promote(db, "r2", "controlled_pilot")  # no approval
    store.promote(db, "r2", "controlled_pilot", approval_id="approval-1")
    _pass(db, "r2", "controlled_pilot", evidence="native_windows_vm", reviewer="reviewer-1")
    with pytest.raises(sqlite3.IntegrityError, match="production gate"):
        store.promote(db, "r2", "production")
    _pass(db, "r2", "production", evidence="native_windows_vm", reviewer="reviewer-1")
    store.promote(db, "r2", "production")


def test_records_are_append_only_and_identity_is_immutable(tmp_path):
    db = _db(tmp_path)
    _release(db, "r1", H1)
    _pass(db, "r1", "offline_evaluation")
    for sql in ("UPDATE detection_releases SET artifact_hash = '" + H2 + "'",
                "UPDATE detection_releases SET signature = 'other'",
                "DELETE FROM detection_releases",
                "UPDATE promotion_gate_results SET result = 'BLOCKED'",
                "DELETE FROM promotion_gate_results"):
        with pytest.raises(sqlite3.IntegrityError):
            with db:
                db.execute(sql)
    with pytest.raises(sqlite3.IntegrityError):
        _release(db, "r-empty", H3, kinds=())


def test_rollback_must_restore_the_known_good_artifact(tmp_path):
    db = _db(tmp_path)
    _release(db, "good", H1)
    _release(db, "bad", H2, prev="good")
    kw = dict(release_id="bad", previous_release_id="good", trigger_reason="drill", initiated_by="csvse",
              simulated=True, evidence_class=SIM, verification={"ok": True})
    with pytest.raises(sqlite3.IntegrityError, match="known-good"):
        store.record_rollback(db, rollback_id="rb0", restored_artifact_hash=H2, **kw)
    with pytest.raises(sqlite3.IntegrityError):
        store.record_rollback(db, rollback_id="rb1", restored_artifact_hash=H1, **(kw | {"simulated": False}))
    store.record_rollback(db, rollback_id="rb2", restored_artifact_hash=H1, **kw)
    assert [r["rollback_id"] for r in store.rollbacks(db)] == ["rb2"]
    for sql in ("UPDATE rollback_events SET trigger_reason = 'x'", "DELETE FROM rollback_events"):
        with pytest.raises(sqlite3.IntegrityError):
            with db:
                db.execute(sql)


def test_signed_gate_decisions_cannot_carry_null_approvers(tmp_path):
    """eval_001's CHECKs let NULL through (three-valued logic); eval_002's triggers refuse it."""
    db = _db(tmp_path)
    cols = ("INSERT INTO gate_decisions(decision_id, gate_id, record_kind, status, evidence_manifest_sha256, "
            "independent_reviewer, product_owner, signed_utc, release_scope, record_json, created_utc) "
            "VALUES (?,?,?,?,?,?,?,?,?,'{}','now')")
    bad = [("n1", "G0", "signed", "BLOCKED", H1, None, "owner-1", "2026-12-01T00:00:00Z", None),
           ("n2", "G0", "signed", "BLOCKED", H1, "reviewer-1", None, "2026-12-01T00:00:00Z", None),
           ("n3", "G0", "signed", "PASS", H1, "reviewer-1", "owner-1", "2026-12-01T00:00:00Z", None),
           ("n4", "G0", "signed", "BLOCKED", None, "reviewer-1", "owner-1", "2026-12-01T00:00:00Z", None),
           ("n5", "G0", "draft", "PASS", H1, "reviewer-1", None, None, None)]
    for row in bad:
        with pytest.raises(sqlite3.IntegrityError):
            with db:
                db.execute(cols, row)
    with db:
        db.execute(cols, ("ok", "G0", "signed", "BLOCKED", H1, "reviewer-1", "owner-1", "2026-12-01T00:00:00Z", None))


# --- Review findings on slice A (each was reproducible before the fix) -----------------------

def test_evidence_class_and_approval_cannot_be_rewritten(tmp_path):
    db = _db(tmp_path)
    _release(db, "r1", H1, stage="offline_evaluation")
    with pytest.raises(sqlite3.IntegrityError, match="evidence class"):
        with db:
            db.execute("UPDATE detection_releases SET evidence_class = 'native_windows_vm'")
    _release(db, "r2", H2, stage="offline_evaluation", evidence="native_windows_vm")
    _pass(db, "r2", "offline_evaluation")
    store.promote(db, "r2", "shadow")
    _pass(db, "r2", "shadow")
    store.promote(db, "r2", "controlled_pilot", approval_id="approval-1")
    for sql in ("UPDATE detection_releases SET approval_id = 'approval-2' WHERE release_id = 'r2'",
                "UPDATE detection_releases SET approval_id = NULL WHERE release_id = 'r2'"):
        with pytest.raises(sqlite3.IntegrityError):
            with db:
                db.execute(sql)


def test_a_later_blocked_result_overrides_an_earlier_pass(tmp_path):
    db = _db(tmp_path)
    _release(db, "r1", H1, stage="offline_evaluation")
    _pass(db, "r1", "offline_evaluation")
    _pass(db, "r1", "offline_evaluation", result="BLOCKED")
    with pytest.raises(sqlite3.IntegrityError, match="latest result"):
        store.promote(db, "r1", "shadow")
    store.record_gate_result(db, gate_result_id="r1-offline-PASS-again", release_id="r1",
                             gate_name="offline_evaluation", result="PASS", metrics={}, evidence_class=SIM)
    store.promote(db, "r1", "shadow")


def test_a_draft_cannot_be_updated_into_a_signed_record_without_approvers(tmp_path):
    db = _db(tmp_path)
    with db:
        db.execute("INSERT INTO gate_decisions(decision_id, gate_id, record_kind, status, evidence_manifest_sha256, "
                   "record_json, created_utc) VALUES ('d', 'G0', 'draft', 'PASS', ?, '{}', 'now')", (H1,))
    for sql in ("UPDATE gate_decisions SET record_kind = 'signed', product_owner = 'owner-1', "
                "signed_utc = '2026-12-01T00:00:00Z', release_scope = 'x'",
                "UPDATE gate_decisions SET independent_reviewer = 'reviewer-1'"):
        with pytest.raises(sqlite3.IntegrityError):
            with db:
                db.execute(sql)
