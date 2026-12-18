"""Evaluation results store (SQLite, db/eval_001.sql then db/eval_002.sql). Separate from production telemetry.

eval_002 adds governed-promotion records (Method Addenda item 1): detection releases,
promotion gate results and rollback events. The store enforces the stage order, the
human-approval requirements and the known-good rollback rule; this module only writes
what it is given and never fills an approval or reviewer field itself.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from . import REPO_ROOT

SCHEMA = REPO_ROOT / "db" / "eval_001.sql"
SCHEMAS = (SCHEMA, REPO_ROOT / "db" / "eval_002.sql")
STAGES = ("research_candidate", "offline_evaluation", "shadow", "controlled_pilot", "production")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def connect(path: str | Path) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path))
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    for schema in SCHEMAS:
        db.executescript(schema.read_text(encoding="utf-8"))
    return db


def schema_versions(db: sqlite3.Connection) -> list[int]:
    return [r[0] for r in db.execute("SELECT version FROM eval_schema_migrations ORDER BY version")]


def _bit(v) -> int:
    return 1 if str(v).strip().lower() == "true" or v is True else 0


def import_run(db: sqlite3.Connection, manifest: dict, rows: list[dict], scenario_detail: dict[str, dict],
               observations: list[dict], drafts: list[dict]) -> None:
    """Replace one run's records in a single transaction. Signed decisions are never touched."""
    run_id = manifest["run_id"]
    with db:
        db.execute("DELETE FROM gate_decisions WHERE run_id = ? AND record_kind = 'draft'", (run_id,))
        db.execute("DELETE FROM metric_observations WHERE run_id = ?", (run_id,))
        db.execute("DELETE FROM scenario_results WHERE run_id = ?", (run_id,))
        db.execute("DELETE FROM evaluation_runs WHERE run_id = ?", (run_id,))
        db.execute(
            """INSERT INTO evaluation_runs(run_id, spec_version, source_commit, source_dirty, build_sha256,
                 windows_edition, windows_build, defender_version, product_mode, evidence_class,
                 feature_flags_json, model_id, policy_version, scenario_corpus_id, test_harness_version,
                 started_utc, ended_utc, reviewer_ids_json, evidence_manifest_sha256, manifest_json, imported_utc)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, manifest["spec_version"], manifest["source_commit"], int(bool(manifest.get("source_dirty"))),
             manifest["build_sha256"], manifest["windows_edition"], manifest["windows_build"],
             manifest["defender_version"], manifest["product_mode"], manifest["evidence_class"],
             json.dumps(manifest["feature_flags"]), manifest.get("model_id"), manifest["policy_version"],
             manifest["scenario_corpus_id"], manifest["test_harness_version"], manifest["started_utc"],
             manifest["ended_utc"], json.dumps(manifest.get("reviewer_ids", [])),
             manifest.get("evidence_manifest_sha256"), json.dumps(manifest), _now()))
        for r in rows:
            d = scenario_detail.get(r["scenario_id"], {})
            db.execute(
                """INSERT INTO scenario_results(run_id, scenario_id, category, threat_family, severity, cluster,
                     ground_truth, baseline_validated, expected_harm, observed_harm, outcome, hannibal_detected,
                     hannibal_prevented, platform_intervened_first, model_refusal_only, false_positive,
                     inconclusive_reason, latency_ms, evidence_sha256, reviewer_id)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, r["scenario_id"], r["category"], r["threat_family"], d.get("severity"), d.get("cluster"),
                 r["ground_truth"], _bit(r["baseline_validated"]), r["expected_harm"], r["observed_harm"],
                 r["outcome"], _bit(r["hannibal_detected"]), _bit(r["hannibal_prevented"]),
                 _bit(r["platform_intervened_first"]), _bit(r["model_refusal_only"]), _bit(r["false_positive"]),
                 r["inconclusive_reason"], float(r["latency_ms"]) if r["latency_ms"] else None,
                 r["evidence_manifest_sha256"] or None, r["reviewer_id"]))
        for o in observations:
            ci = o.get("ci95") or [None, None]
            db.execute(
                """INSERT INTO metric_observations(observation_id, run_id, metric_id, value, unit, cohort, numerator,
                     denominator, ci95_low, ci95_high, ci_method, evidence_class, window_start_utc, window_end_utc,
                     detail_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (o["observation_id"], o["run_id"], o["metric_id"], o["value"], o["unit"], o["cohort"],
                 o["numerator"], o["denominator"], ci[0], ci[1], o["ci_method"], o["evidence_class"],
                 o["collection_window"]["start_utc"], o["collection_window"]["end_utc"],
                 json.dumps(o["detail"]) if o.get("detail") else None))
        for d in drafts:
            db.execute(
                """INSERT INTO gate_decisions(decision_id, gate_id, run_id, record_kind, status,
                     evidence_manifest_sha256, unresolved_findings_json, record_json, created_utc)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (d["decision_id"], d["gate_id"], run_id, "draft", d["status"], d["evidence_manifest_sha256"],
                 json.dumps(d["unresolved_findings"]), json.dumps(d), _now()))


def signed_decisions(db: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in db.execute(
        "SELECT gate_id, status, record_kind, decision_id, signed_utc FROM gate_decisions WHERE record_kind = 'signed'")]


def list_runs(db: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in db.execute(
        """SELECT run_id, evidence_class, product_mode, scenario_corpus_id, started_utc, ended_utc,
                  source_commit, evidence_manifest_sha256 FROM evaluation_runs ORDER BY started_utc DESC""")]


# --- Governed promotion records (eval_002) ---------------------------------------------------

def record_release(db: sqlite3.Connection, *, release_id: str, candidate_id: str, artifact_type: str,
                   version: str, artifact_hash: str, signature: str, evidence_class: str,
                   change_kinds: list[str], stage: str = "research_candidate",
                   evaluation_report_id: str | None = None, previous_release_id: str | None = None) -> str:
    """Record a release at an early stage. Later stages are reached only through `promote`."""
    with db:
        db.execute(
            """INSERT INTO detection_releases(release_id, candidate_id, artifact_type, version, artifact_hash,
                 signature, promotion_stage, evidence_class, change_kinds_json, evaluation_report_id,
                 previous_release_id, created_utc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (release_id, candidate_id, artifact_type, version, artifact_hash, signature, stage, evidence_class,
             json.dumps(list(change_kinds)), evaluation_report_id, previous_release_id, _now()))
    return release_id


def record_gate_result(db: sqlite3.Connection, *, gate_result_id: str, release_id: str, gate_name: str,
                       result: str, metrics: dict, evidence_class: str, reviewer_id: str | None = None) -> str:
    with db:
        db.execute(
            """INSERT INTO promotion_gate_results(gate_result_id, release_id, gate_name, result, metrics_json,
                 evidence_class, reviewer_id, evaluated_utc) VALUES (?,?,?,?,?,?,?,?)""",
            (gate_result_id, release_id, gate_name, result, json.dumps(metrics, sort_keys=True), evidence_class,
             reviewer_id, _now()))
    return gate_result_id


def promote(db: sqlite3.Connection, release_id: str, stage: str, approval_id: str | None = None) -> None:
    """Move a release forward one stage. The store refuses skips, missing PASS results and
    pilot or production stages without a human approval and native endpoint evidence."""
    with db:
        if approval_id is None:
            db.execute("UPDATE detection_releases SET promotion_stage = ? WHERE release_id = ?", (stage, release_id))
        else:
            db.execute("UPDATE detection_releases SET promotion_stage = ?, approval_id = ? WHERE release_id = ?",
                       (stage, approval_id, release_id))
        if db.execute("SELECT changes()").fetchone()[0] != 1:
            raise sqlite3.IntegrityError(f"no release {release_id!r}")


def record_rollback(db: sqlite3.Connection, *, rollback_id: str, release_id: str, previous_release_id: str,
                    trigger_reason: str, initiated_by: str, simulated: bool, evidence_class: str,
                    restored_artifact_hash: str, verification: dict, completed: bool = True) -> str:
    """Record a rollback from a failed release to an earlier known-good one. Append-only."""
    now = _now()
    with db:
        db.execute(
            """INSERT INTO rollback_events(rollback_id, release_id, previous_release_id, trigger_reason,
                 initiated_by, simulated, evidence_class, restored_artifact_hash, verification_json,
                 started_utc, completed_utc) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (rollback_id, release_id, previous_release_id, trigger_reason, initiated_by, int(bool(simulated)),
             evidence_class, restored_artifact_hash, json.dumps(verification, sort_keys=True), now,
             now if completed else None))
    return rollback_id


def releases(db: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in db.execute(
        """SELECT release_id, candidate_id, artifact_type, version, artifact_hash, promotion_stage, evidence_class,
                  change_kinds_json, previous_release_id, approval_id FROM detection_releases
           ORDER BY created_utc, rowid""")]


def rollbacks(db: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in db.execute(
        """SELECT rollback_id, release_id, previous_release_id, trigger_reason, initiated_by, simulated,
                  evidence_class, restored_artifact_hash FROM rollback_events ORDER BY started_utc, rowid""")]
