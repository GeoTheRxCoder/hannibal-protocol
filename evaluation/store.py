"""Evaluation results store (SQLite, db/eval_001.sql). Separate from production telemetry."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from . import REPO_ROOT

SCHEMA = REPO_ROOT / "db" / "eval_001.sql"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def connect(path: str | Path) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path))
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA.read_text(encoding="utf-8"))
    return db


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
